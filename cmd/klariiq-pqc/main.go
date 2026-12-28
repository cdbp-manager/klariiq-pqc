package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	pqc "github.com/cdbp-manager/klariiq-pqc"
)

func usage() {
	fmt.Fprintf(os.Stderr, `klariiq-pqc — Hybrid Post-Quantum Envelope Encryption CLI (X25519 + ML-KEM-1024 + AES-256-GCM)

Usage:
  klariiq-pqc keygen -priv <priv.json> -pub <pub.json>
  klariiq-pqc seal   -pub  <pub.json>  [-in <file>] [-out <env.json>] [-aad <str>]
  klariiq-pqc open   -priv <priv.json> [-in <env.json>] [-out <file>] [-aad <str>]
`)
}

func readInput(path string) ([]byte, error) {
	if path == "" || path == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(path)
}

func writeOutput(path string, data []byte, perm os.FileMode) error {
	if path == "" || path == "-" {
		_, err := os.Stdout.Write(data)
		return err
	}
	return os.WriteFile(path, data, perm)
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
		pb, err := os.ReadFile(*pubPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		var pub pqc.PublicKey
		if err := json.Unmarshal(pb, &pub); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		pt, err := readInput(*inPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		env, err := pqc.Seal(&pub, pt, []byte(*aad))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		raw, _ := pqc.MarshalJSONIndent(env)
		if err := writeOutput(*outPath, append(raw, '\n'), 0644); err != nil {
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
		pb, err := os.ReadFile(*privPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		var priv pqc.PrivateKey
		if err := json.Unmarshal(pb, &priv); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		raw, err := readInput(*inPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		var env pqc.Envelope
		if err := json.Unmarshal(raw, &env); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		pt, err := pqc.Open(&priv, &env, []byte(*aad))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := writeOutput(*outPath, pt, 0600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}

	default:
		usage()
		os.Exit(2)
	}
}
