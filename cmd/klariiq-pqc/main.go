package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	pqc "github.com/cdbp-manager/klariiq-pqc"
)

func usage() {
	fmt.Fprintf(os.Stderr, `klariiq-pqc — High-Performance Hybrid PQC Envelope CLI (X25519 + ML-KEM-1024 + AES-256-GCM)

Usage:
  klariiq-pqc keygen      -priv <priv.json> -pub <pub.json>
  klariiq-pqc seal        -pub  <pub.json>  [-in <file>] [-out <env.json>] [-aad <str>]
  klariiq-pqc open        -priv <priv.json> [-in <env.json>] [-out <file>] [-aad <str>]
  klariiq-pqc seal-stream -pub  <pub.json>  [-in <file>] [-out <file.kpqc>] [-aad <str>]
  klariiq-pqc open-stream -priv <priv.json> [-in <file.kpqc>] [-out <file>] [-aad <str>]
`)
}

func openInput(path string) (io.ReadCloser, error) {
	if path == "" || path == "-" {
		return io.NopCloser(os.Stdin), nil
	}
	return os.Open(path)
}

func openOutput(path string, perm os.FileMode) (io.WriteCloser, error) {
	if path == "" || path == "-" {
		return nopWriteCloser{os.Stdout}, nil
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

func loadPub(path string) (*pqc.PublicKey, error) {
	pb, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var pub pqc.PublicKey
	return &pub, json.Unmarshal(pb, &pub)
}

func loadPriv(path string) (*pqc.PrivateKey, error) {
	pb, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var priv pqc.PrivateKey
	return &priv, json.Unmarshal(pb, &priv)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)

	switch cmd {
	case "keygen":
		privPath := fs.String("priv", "pqc_priv.json", "output private key path (chmod 0600)")
		pubPath := fs.String("pub", "pqc_pub.json", "output public key path")
		_ = fs.Parse(os.Args[2:])
		priv, pub, err := pqc.GenerateKeyPair()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		privJSON, _ := pqc.MarshalJSONIndent(priv)
		pubJSON, _ := pqc.MarshalJSONIndent(pub)
		if err := os.WriteFile(*privPath, privJSON, 0600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := os.WriteFile(*pubPath, pubJSON, 0644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("Generated Hybrid PQC keypair %s\n  private: %s (0600)\n  public:  %s\n", pub.KeyID, *privPath, *pubPath)

	case "seal":
		pubPath := fs.String("pub", "", "public key JSON path")
		inPath := fs.String("in", "-", "input file path (default stdin)")
		outPath := fs.String("out", "-", "output envelope JSON path (default stdout)")
		aad := fs.String("aad", "", "optional associated authenticated data")
		_ = fs.Parse(os.Args[2:])
		if *pubPath == "" {
			usage()
			os.Exit(2)
		}
		pub, err := loadPub(*pubPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		rc, err := openInput(*inPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		pt, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		env, err := pqc.Seal(pub, pt, []byte(*aad))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		raw, _ := pqc.MarshalJSONIndent(env)
		wc, err := openOutput(*outPath, 0644)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		_, err = wc.Write(append(raw, '\n'))
		wc.Close()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}

	case "open":
		privPath := fs.String("priv", "", "private key JSON path")
		inPath := fs.String("in", "-", "input envelope JSON path (default stdin)")
		outPath := fs.String("out", "-", "output plaintext path (default stdout)")
		aad := fs.String("aad", "", "optional associated authenticated data")
		_ = fs.Parse(os.Args[2:])
		if *privPath == "" {
			usage()
			os.Exit(2)
		}
		priv, err := loadPriv(*privPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		rc, err := openInput(*inPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		raw, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		var env pqc.Envelope
		if err := json.Unmarshal(raw, &env); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		pt, err := pqc.Open(priv, &env, []byte(*aad))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		wc, err := openOutput(*outPath, 0600)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		_, err = wc.Write(pt)
		wc.Close()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}

	case "seal-stream":
		pubPath := fs.String("pub", "", "public key JSON path")
		inPath := fs.String("in", "-", "input file path (default stdin)")
		outPath := fs.String("out", "-", "output binary .kpqc stream path (default stdout)")
		aad := fs.String("aad", "", "optional associated authenticated data")
		workers := fs.Int("workers", 0, "parallel encryption workers (0=auto, 1=single-core O(1) RAM)")
		_ = fs.Parse(os.Args[2:])
		if *pubPath == "" {
			usage()
			os.Exit(2)
		}
		pub, err := loadPub(*pubPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		sealer, err := pqc.NewSealer(pub)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		rc, err := openInput(*inPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		defer rc.Close()
		wc, err := openOutput(*outPath, 0644)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		bw := bufio.NewWriterSize(wc, 256*1024)
		if _, err := sealer.SealStreamParallel(bw, bufio.NewReaderSize(rc, 256*1024), []byte(*aad), *workers); err != nil {
			wc.Close()
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := bw.Flush(); err != nil {
			wc.Close()
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		wc.Close()

	case "open-stream":
		privPath := fs.String("priv", "", "private key JSON path")
		inPath := fs.String("in", "-", "input binary .kpqc stream path (default stdin)")
		outPath := fs.String("out", "-", "output plaintext path (default stdout)")
		aad := fs.String("aad", "", "optional associated authenticated data")
		workers := fs.Int("workers", 0, "parallel decryption workers (0=auto, 1=single-core O(1) RAM)")
		_ = fs.Parse(os.Args[2:])
		if *privPath == "" {
			usage()
			os.Exit(2)
		}
		priv, err := loadPriv(*privPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		opener, err := pqc.NewOpener(priv)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		rc, err := openInput(*inPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		defer rc.Close()
		wc, err := openOutput(*outPath, 0600)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		bw := bufio.NewWriterSize(wc, 256*1024)
		if _, err := opener.OpenStreamParallel(bw, bufio.NewReaderSize(rc, 256*1024), []byte(*aad), *workers); err != nil {
			wc.Close()
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := bw.Flush(); err != nil {
			wc.Close()
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		wc.Close()

	default:
		usage()
		os.Exit(2)
	}
}
