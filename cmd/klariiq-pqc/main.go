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
	fmt.Fprintf(os.Stderr, `klariiq-pqc — Zero-Dependency Hybrid PQC Envelope CLI (NIST FIPS 203 + Korean KpqC)

Usage:
  klariiq-pqc keygen      [-kem <suite>] -priv <priv.json> -pub <pub.json>
  klariiq-pqc seal        -pub  <pub.json>  [-in <file>] [-out <env.json>] [-aad <str>]
  klariiq-pqc open        -priv <priv.json> [-in <env.json>] [-out <file>] [-aad <str>]
  klariiq-pqc seal-stream -pub  <pub.json>  [-in <file>] [-out <file.kpqc>] [-aad <str>] [-workers <N>]
  klariiq-pqc open-stream -priv <priv.json> [-in <file.kpqc>] [-out <file>] [-aad <str>] [-workers <N>]

KEM suites (-kem):
  ml-kem-1024  (default) NIST FIPS 203 Category 5 / KCMVP
  smaug-t1     Korean KpqC SMAUG-T1 (Category 1)
  smaug-t3     Korean KpqC SMAUG-T3 (Category 3)
  smaug-t5     Korean KpqC SMAUG-T5 (Category 5)
  ntru+768     Korean KpqC NTRU+768 (Category 1)
  ntru+864     Korean KpqC NTRU+864 (Category 3)
  ntru+1152    Korean KpqC NTRU+1152 (Category 5)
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
		kemFlag := fs.String("kem", "ml-kem-1024", "KEM suite: ml-kem-1024, smaug-t1, smaug-t3, smaug-t5, ntru+768, ntru+864, ntru+1152")
		privPath := fs.String("priv", "pqc_priv.json", "output private key path (chmod 0600)")
		pubPath := fs.String("pub", "pqc_pub.json", "output public key path")
		_ = fs.Parse(os.Args[2:])
		suite, err := pqc.ParseSuite(*kemFlag)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		priv, pub, err := pqc.GenerateKeyPairWithSuite(suite)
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
		fmt.Printf("Generated Hybrid PQC keypair %s (%s)\n  private: %s (0600)\n  public:  %s\n", pub.KeyID, pub.Alg, *privPath, *pubPath)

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
