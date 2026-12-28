package pqc

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"sync"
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

	// 1. Convenience API + Sealer/Opener cross-compatibility
	env, err := Seal(pub, msg, aad)
	if err != nil {
		t.Fatalf("Seal failed: %v", err)
	}
	opener, err := NewOpener(priv)
	if err != nil {
		t.Fatalf("NewOpener failed: %v", err)
	}
	got, err := opener.Open(env, aad)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("Open mismatch: err=%v got=%q", err, got)
	}

	// 2. Binary wire format round-trip
	sealer, err := NewSealer(pub)
	if err != nil {
		t.Fatalf("NewSealer failed: %v", err)
	}
	wire, err := sealer.SealBinary(msg, aad)
	if err != nil {
		t.Fatalf("SealBinary failed: %v", err)
	}
	if len(wire) != BinaryHeaderSize+len(msg)+wireGCMTagLen {
		t.Fatalf("unexpected binary wire size: got %d", len(wire))
	}
	gotBin, err := opener.OpenBinary(wire, aad)
	if err != nil || !bytes.Equal(gotBin, msg) {
		t.Fatalf("OpenBinary mismatch: err=%v", err)
	}
}

func TestTamperDetection(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sealer, _ := NewSealer(pub)
	opener, _ := NewOpener(priv)

	// JSON tamper checks
	env, _ := sealer.Seal([]byte("secret payload"), []byte("context-a"))
	if _, err := opener.Open(env, []byte("context-b")); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed for wrong AAD, got %v", err)
	}
	ct, _ := base64.StdEncoding.DecodeString(env.Ciphertext)
	ct[0] ^= 0x01
	tCT := *env
	tCT.Ciphertext = base64.StdEncoding.EncodeToString(ct)
	if _, err := opener.Open(&tCT, []byte("context-a")); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed for tampered ciphertext, got %v", err)
	}
	mlct, _ := base64.StdEncoding.DecodeString(env.MLKEMCT)
	mlct[len(mlct)/2] ^= 0x80
	tML := *env
	tML.MLKEMCT = base64.StdEncoding.EncodeToString(mlct)
	if _, err := opener.Open(&tML, []byte("context-a")); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed for tampered ML-KEM CT, got %v", err)
	}
	otherPriv, _, _ := GenerateKeyPair()
	if _, err := Open(otherPriv, env, []byte("context-a")); !errors.Is(err, ErrKeyIDMismatch) {
		t.Fatalf("expected ErrKeyIDMismatch for wrong key, got %v", err)
	}

	// Binary wire tamper checks (header bit flip, ML-KEM bit flip, payload bit flip, wrong AAD)
	wire, _ := sealer.SealBinary([]byte("binary secret"), []byte("bin-aad"))
	for _, pos := range []int{12, 500, BinaryHeaderSize - 1, len(wire) - 1} {
		bad := append([]byte(nil), wire...)
		bad[pos] ^= 0x01
		if _, err := opener.OpenBinary(bad, []byte("bin-aad")); !errors.Is(err, ErrDecryptionFailed) {
			t.Fatalf("binary tamper at offset %d not caught: %v", pos, err)
		}
	}
	if _, err := opener.OpenBinary(wire, []byte("wrong-aad")); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("binary wrong AAD not caught: %v", err)
	}
}

func TestStreamRoundTripAndSecurity(t *testing.T) {
	priv, pub, _ := GenerateKeyPair()
	sealer, _ := NewSealer(pub)
	opener, _ := NewOpener(priv)
	aad := []byte("file:quantum-transfer.bin")

	sizes := []int{0, 1, 17, StreamChunkSize - 1, StreamChunkSize, StreamChunkSize + 1, 3*StreamChunkSize + 777}
	for _, sz := range sizes {
		src := make([]byte, sz)
		_, _ = io.ReadFull(rand.Reader, src)

		var enc bytes.Buffer
		nw, err := sealer.SealStream(&enc, bytes.NewReader(src), aad)
		if err != nil || int(nw) != sz {
			t.Fatalf("SealStream(sz=%d) failed: nw=%d err=%v", sz, nw, err)
		}

		var dec bytes.Buffer
		nr, err := opener.OpenStream(&dec, bytes.NewReader(enc.Bytes()), aad)
		if err != nil || int(nr) != sz || !bytes.Equal(dec.Bytes(), src) {
			t.Fatalf("OpenStream(sz=%d) failed: nr=%d err=%v", sz, nr, err)
		}
	}

	// Stream truncation attack (drop the final chunk from a 3-chunk stream)
	big := make([]byte, 2*StreamChunkSize+100)
	_, _ = io.ReadFull(rand.Reader, big)
	var enc bytes.Buffer
	_, _ = sealer.SealStream(&enc, bytes.NewReader(big), aad)
	raw := enc.Bytes()

	// Keep header + first chunk only -> must fail with ErrTruncatedStream
	firstChunkEnd := BinaryHeaderSize + chunkFrameHdr + StreamChunkSize + wireGCMTagLen
	var out bytes.Buffer
	if _, err := opener.OpenStream(&out, bytes.NewReader(raw[:firstChunkEnd]), aad); !errors.Is(err, ErrTruncatedStream) {
		t.Fatalf("expected ErrTruncatedStream, got %v", err)
	}

	// Chunk swap attack (swap chunk 0 and chunk 1) -> must fail with ErrDecryptionFailed
	c0 := raw[BinaryHeaderSize:firstChunkEnd]
	c1End := firstChunkEnd + chunkFrameHdr + StreamChunkSize + wireGCMTagLen
	c1 := raw[firstChunkEnd:c1End]
	swapped := make([]byte, 0, len(raw))
	swapped = append(swapped, raw[:BinaryHeaderSize]...)
	swapped = append(swapped, c1...)
	swapped = append(swapped, c0...)
	swapped = append(swapped, raw[c1End:]...)
	out.Reset()
	if _, err := opener.OpenStream(&out, bytes.NewReader(swapped), aad); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed on chunk swap, got %v", err)
	}

	// Trailing garbage after final chunk -> must fail
	withTrail := append(append([]byte(nil), raw...), 0x00)
	out.Reset()
	if _, err := opener.OpenStream(&out, bytes.NewReader(withTrail), aad); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed on trailing bytes, got %v", err)
	}
}

func TestConcurrentSealerOpener(t *testing.T) {
	priv, pub, _ := GenerateKeyPair()
	sealer, _ := NewSealer(pub)
	opener, _ := NewOpener(priv)

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			msg := []byte("concurrent payload")
			aad := []byte{byte(id)}
			for i := 0; i < 20; i++ {
				w, err := sealer.SealBinary(msg, aad)
				if err != nil {
					t.Errorf("SealBinary err: %v", err)
					return
				}
				pt, err := opener.OpenBinary(w, aad)
				if err != nil || !bytes.Equal(pt, msg) {
					t.Errorf("OpenBinary err: %v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func BenchmarkLegacySealOpen4KB(b *testing.B) {
	priv, pub, _ := GenerateKeyPair()
	payload := make([]byte, 4096)
	aad := []byte("bench")
	b.ReportAllocs()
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

func BenchmarkSealerOpenerJSON4KB(b *testing.B) {
	priv, pub, _ := GenerateKeyPair()
	sealer, _ := NewSealer(pub)
	opener, _ := NewOpener(priv)
	payload := make([]byte, 4096)
	aad := []byte("bench")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		env, err := sealer.Seal(payload, aad)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := opener.Open(env, aad); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSealerOpenerBinary4KB(b *testing.B) {
	priv, pub, _ := GenerateKeyPair()
	sealer, _ := NewSealer(pub)
	opener, _ := NewOpener(priv)
	payload := make([]byte, 4096)
	aad := []byte("bench")
	wireBuf := make([]byte, 0, BinaryHeaderSize+len(payload)+wireGCMTagLen)
	ptBuf := make([]byte, 0, len(payload))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w, err := sealer.SealBinaryAppend(wireBuf[:0], payload, aad)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := opener.OpenBinaryAppend(ptBuf[:0], w, aad); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSealerOpenerBinaryParallel4KB(b *testing.B) {
	priv, pub, _ := GenerateKeyPair()
	sealer, _ := NewSealer(pub)
	opener, _ := NewOpener(priv)
	payload := make([]byte, 4096)
	aad := []byte("bench")
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		wireBuf := make([]byte, 0, BinaryHeaderSize+len(payload)+wireGCMTagLen)
		ptBuf := make([]byte, 0, len(payload))
		for pb.Next() {
			w, err := sealer.SealBinaryAppend(wireBuf[:0], payload, aad)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := opener.OpenBinaryAppend(ptBuf[:0], w, aad); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkStream16MB_Seal(b *testing.B) {
	_, pub, _ := GenerateKeyPair()
	sealer, _ := NewSealer(pub)
	data := make([]byte, 16*1024*1024)
	aad := []byte("stream-16m")
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := sealer.SealStream(io.Discard, bytes.NewReader(data), aad); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStream16MB_Open(b *testing.B) {
	priv, pub, _ := GenerateKeyPair()
	sealer, _ := NewSealer(pub)
	opener, _ := NewOpener(priv)
	data := make([]byte, 16*1024*1024)
	aad := []byte("stream-16m")
	var enc bytes.Buffer
	if _, err := sealer.SealStream(&enc, bytes.NewReader(data), aad); err != nil {
		b.Fatal(err)
	}
	wire := enc.Bytes()
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := opener.OpenStream(io.Discard, bytes.NewReader(wire), aad); err != nil {
			b.Fatal(err)
		}
	}
}
