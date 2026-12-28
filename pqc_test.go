package pqc

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	derivedPub, err := priv.Public()
	if err != nil {
		t.Fatalf("Public() failed: %v", err)
	}
	if derivedPub.KeyID != pub.KeyID || derivedPub.X25519Pub != pub.X25519Pub || derivedPub.MLKEMEK != pub.MLKEMEK {
		t.Fatalf("derived public key mismatch")
	}

	msg := []byte("KLARiiQ Hybrid Post-Quantum Envelope Encryption — X25519 + FIPS 203 ML-KEM-1024")
	aad := []byte("doc-id:2026-001")

	env, err := Seal(pub, msg, aad)
	if err != nil {
		t.Fatalf("Seal failed: %v", err)
	}
	if env.Version != EnvelopeVersion || env.Alg != AlgorithmID {
		t.Fatalf("unexpected envelope metadata: %+v", env)
	}

	got, err := Open(priv, env, aad)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("plaintext mismatch: got %q want %q", got, msg)
	}
}

func TestTamperDetection(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	env, err := Seal(pub, []byte("secret payload"), []byte("context-a"))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Wrong AAD must fail
	if _, err := Open(priv, env, []byte("context-b")); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed for wrong AAD, got %v", err)
	}

	// 2. Flip 1 bit in AES-GCM ciphertext
	ct, _ := base64.StdEncoding.DecodeString(env.Ciphertext)
	ct[0] ^= 0x01
	tamperedCT := *env
	tamperedCT.Ciphertext = base64.StdEncoding.EncodeToString(ct)
	if _, err := Open(priv, &tamperedCT, []byte("context-a")); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed for tampered ciphertext, got %v", err)
	}

	// 3. Flip 1 bit in ML-KEM-1024 ciphertext (implicit rejection -> wrong shared secret -> GCM fails)
	mlct, _ := base64.StdEncoding.DecodeString(env.MLKEMCT)
	mlct[len(mlct)/2] ^= 0x80
	tamperedML := *env
	tamperedML.MLKEMCT = base64.StdEncoding.EncodeToString(mlct)
	if _, err := Open(priv, &tamperedML, []byte("context-a")); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed for tampered ML-KEM ciphertext, got %v", err)
	}

	// 4. Wrong private key must fail with ErrKeyIDMismatch
	otherPriv, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(otherPriv, env, []byte("context-a")); !errors.Is(err, ErrKeyIDMismatch) {
		t.Fatalf("expected ErrKeyIDMismatch for wrong key, got %v", err)
	}
}

func BenchmarkSealOpen(b *testing.B) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		b.Fatal(err)
	}
	payload := make([]byte, 4096)
	aad := []byte("bench")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		env, err := Seal(pub, payload, aad)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := Open(priv, env, aad); err != nil {
			b.Fatal(err)
		}
	}
}
