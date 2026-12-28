package pqc

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"sync"
	"testing"
)

func TestStackHMACMatchesStdlib(t *testing.T) {
	keys := [][]byte{[]byte("PQC-1234567890ab"), bytes.Repeat([]byte{0xab}, 32), bytes.Repeat([]byte{0x55}, 64)}
	msgs := [][]byte{[]byte("short"), bytes.Repeat([]byte{0x42}, 64), bytes.Repeat([]byte{0x7f}, 128)}
	for _, k := range keys {
		for _, m := range msgs {
			h := hmac.New(sha256.New, k)
			h.Write(m)
			want := h.Sum(nil)

			var got [32]byte
			hmacSHA256Stack(&got, k, m)
			if !bytes.Equal(got[:], want) {
				t.Fatalf("hmacSHA256Stack mismatch for keyLen=%d msgLen=%d", len(k), len(m))
			}
		}
	}
}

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
	opener, err := NewOpener(priv)
	if err != nil {
		t.Fatalf("NewOpener failed: %v", err)
	}
	got, err := opener.Open(env, aad)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("Open mismatch: err=%v got=%q", err, got)
	}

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

func TestStreamRoundTripAndParallelInterchange(t *testing.T) {
	priv, pub, _ := GenerateKeyPair()
	sealer, _ := NewSealer(pub)
	opener, _ := NewOpener(priv)
	aad := []byte("file:quantum-transfer.bin")

	sizes := []int{0, 1, 17, StreamChunkSize - 1, StreamChunkSize, StreamChunkSize + 1, 5*StreamChunkSize + 777}
	for _, sz := range sizes {
		src := make([]byte, sz)
		_, _ = io.ReadFull(rand.Reader, src)

		// 1. Single-core SealStream -> Parallel OpenStreamParallel
		var enc1 bytes.Buffer
		nw, err := sealer.SealStream(&enc1, bytes.NewReader(src), aad)
		if err != nil || int(nw) != sz {
			t.Fatalf("SealStream(sz=%d) failed: nw=%d err=%v", sz, nw, err)
		}
		var dec1 bytes.Buffer
		nr, err := opener.OpenStreamParallel(&dec1, bytes.NewReader(enc1.Bytes()), aad, 4)
		if err != nil || int(nr) != sz || !bytes.Equal(dec1.Bytes(), src) {
			t.Fatalf("OpenStreamParallel(sz=%d) failed: nr=%d err=%v", sz, nr, err)
		}

		// 2. Parallel SealStreamParallel -> Single-core OpenStream (100% wire-compatible!)
		var enc2 bytes.Buffer
		nw, err = sealer.SealStreamParallel(&enc2, bytes.NewReader(src), aad, 4)
		if err != nil || int(nw) != sz {
			t.Fatalf("SealStreamParallel(sz=%d) failed: nw=%d err=%v", sz, nw, err)
		}
		var dec2 bytes.Buffer
		nr, err = opener.OpenStream(&dec2, bytes.NewReader(enc2.Bytes()), aad)
		if err != nil || int(nr) != sz || !bytes.Equal(dec2.Bytes(), src) {
			t.Fatalf("OpenStream(sz=%d) from parallel stream failed: nr=%d err=%v", sz, nr, err)
		}
	}

	// Stream truncation, chunk swap, and trailing bytes checks (both single & parallel)
	big := make([]byte, 3*StreamChunkSize+100)
	_, _ = io.ReadFull(rand.Reader, big)
	var enc bytes.Buffer
	_, _ = sealer.SealStreamParallel(&enc, bytes.NewReader(big), aad, 4)
	raw := enc.Bytes()

	firstChunkEnd := BinaryHeaderSize + chunkFrameHdr + StreamChunkSize + wireGCMTagLen
	var out bytes.Buffer
	if _, err := opener.OpenStream(&out, bytes.NewReader(raw[:firstChunkEnd]), aad); !errors.Is(err, ErrTruncatedStream) {
		t.Fatalf("expected ErrTruncatedStream, got %v", err)
	}
	out.Reset()
	if _, err := opener.OpenStreamParallel(&out, bytes.NewReader(raw[:firstChunkEnd]), aad, 4); !errors.Is(err, ErrTruncatedStream) {
		t.Fatalf("parallel expected ErrTruncatedStream, got %v", err)
	}

	// Chunk swap attack
	c0 := raw[BinaryHeaderSize:firstChunkEnd]
	c1End := firstChunkEnd + chunkFrameHdr + StreamChunkSize + wireGCMTagLen
	c1 := raw[firstChunkEnd:c1End]
	swapped := make([]byte, 0, len(raw))
	swapped = append(swapped, raw[:BinaryHeaderSize]...)
	swapped = append(swapped, c1...)
	swapped = append(swapped, c0...)
	swapped = append(swapped, raw[c1End:]...)
	out.Reset()
	if _, err := opener.OpenStreamParallel(&out, bytes.NewReader(swapped), aad, 4); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("parallel expected ErrDecryptionFailed on chunk swap, got %v", err)
	}
}

func TestSessionRoundTripAndSecurity(t *testing.T) {
	priv, pub, _ := GenerateKeyPair()
	sealer, _ := NewSealer(pub)
	opener, _ := NewOpener(priv)

	hs, tx, err := sealer.NewSession([]byte("tenant:alpha"))
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	defer tx.Close()

	// Wrong session AAD must reject handshake
	if _, err := opener.OpenSession(hs, []byte("tenant:beta")); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected handshake reject on wrong AAD, got %v", err)
	}
	// Tampered handshake tag must fail
	badHS := append([]byte(nil), hs...)
	badHS[len(badHS)-1] ^= 0x01
	if _, err := opener.OpenSession(badHS, []byte("tenant:alpha")); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected handshake reject on tampered tag, got %v", err)
	}

	rx, err := opener.OpenSession(hs, []byte("tenant:alpha"))
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	defer rx.Close()

	// Concurrent encrypt/decrypt across 8 goroutines
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			msg := []byte("high-frequency quantum-safe session packet")
			mAAD := []byte{byte(id)}
			var wBuf, pBuf []byte
			for i := 0; i < 50; i++ {
				var err error
				wBuf, err = tx.EncryptAppend(wBuf[:0], msg, mAAD)
				if err != nil {
					t.Errorf("EncryptAppend: %v", err)
					return
				}
				pBuf, err = rx.DecryptAppend(pBuf[:0], wBuf, mAAD)
				if err != nil || !bytes.Equal(pBuf, msg) {
					t.Errorf("DecryptAppend mismatch: %v", err)
					return
				}
				// Wrong msgAAD must fail
				if _, err := rx.DecryptAppend(pBuf[:0], wBuf, []byte{byte(id + 1)}); !errors.Is(err, ErrDecryptionFailed) {
					t.Errorf("wrong msgAAD not caught")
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

func BenchmarkSessionEncryptDecrypt4KB(b *testing.B) {
	priv, pub, _ := GenerateKeyPair()
	sealer, _ := NewSealer(pub)
	opener, _ := NewOpener(priv)
	hs, tx, _ := sealer.NewSession([]byte("bench-sess"))
	rx, _ := opener.OpenSession(hs, []byte("bench-sess"))
	payload := make([]byte, 4096)
	aad := []byte("row-1")
	wBuf := make([]byte, 0, len(payload)+SessionMsgOverhead)
	pBuf := make([]byte, 0, len(payload))
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w, err := tx.EncryptAppend(wBuf[:0], payload, aad)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := rx.DecryptAppend(pBuf[:0], w, aad); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSessionParallel4KB(b *testing.B) {
	priv, pub, _ := GenerateKeyPair()
	sealer, _ := NewSealer(pub)
	opener, _ := NewOpener(priv)
	hs, tx, _ := sealer.NewSession([]byte("bench-sess"))
	rx, _ := opener.OpenSession(hs, []byte("bench-sess"))
	payload := make([]byte, 4096)
	aad := []byte("row-1")
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		wBuf := make([]byte, 0, len(payload)+SessionMsgOverhead)
		pBuf := make([]byte, 0, len(payload))
		for pb.Next() {
			w, err := tx.EncryptAppend(wBuf[:0], payload, aad)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := rx.DecryptAppend(pBuf[:0], w, aad); err != nil {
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

func BenchmarkStream16MB_SealParallel(b *testing.B) {
	_, pub, _ := GenerateKeyPair()
	sealer, _ := NewSealer(pub)
	data := make([]byte, 16*1024*1024)
	aad := []byte("stream-16m")
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := sealer.SealStreamParallel(io.Discard, bytes.NewReader(data), aad, 0); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStream16MB_OpenParallel(b *testing.B) {
	priv, pub, _ := GenerateKeyPair()
	sealer, _ := NewSealer(pub)
	opener, _ := NewOpener(priv)
	data := make([]byte, 16*1024*1024)
	aad := []byte("stream-16m")
	var enc bytes.Buffer
	if _, err := sealer.SealStreamParallel(&enc, bytes.NewReader(data), aad, 0); err != nil {
		b.Fatal(err)
	}
	wire := enc.Bytes()
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := opener.OpenStreamParallel(io.Discard, bytes.NewReader(wire), aad, 0); err != nil {
			b.Fatal(err)
		}
	}
}

func TestCryptoAgilityAllSuites(t *testing.T) {
	payload := bytes.Repeat([]byte("KLARiiQ Hybrid PQC Korean KpqC + NIST FIPS 203! "), 4096) // ~192 KiB
	aad := []byte("defense-airgap-transfer-v2")

	for _, suite := range SupportedSuites() {
		t.Run(string(suite), func(t *testing.T) {
			priv, pub, err := GenerateKeyPairWithSuite(suite)
			if err != nil {
				t.Fatalf("GenerateKeyPairWithSuite(%s): %v", suite, err)
			}
			gotSuite, err := pub.Suite()
			if err != nil || gotSuite != suite {
				t.Fatalf("pub.Suite() = %q, %v; want %q", gotSuite, err, suite)
			}
			derivedPub, err := priv.Public()
			if err != nil || derivedPub.KeyID != pub.KeyID {
				t.Fatalf("priv.Public() mismatch: %v", err)
			}

			sealer, err := NewSealer(pub)
			if err != nil {
				t.Fatalf("NewSealer: %v", err)
			}
			opener, err := NewOpener(priv)
			if err != nil {
				t.Fatalf("NewOpener: %v", err)
			}
			if sealer.Suite() != suite || opener.Suite() != suite {
				t.Fatalf("suite mismatch")
			}

			// 1. JSON Envelope round-trip
			env, err := sealer.Seal(payload[:1024], aad)
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}
			pt, err := opener.Open(env, aad)
			if err != nil || !bytes.Equal(pt, payload[:1024]) {
				t.Fatalf("Open JSON failed: %v", err)
			}

			// 2. Binary Wire round-trip + tamper check
			wire, err := sealer.SealBinary(payload[:4096], aad)
			if err != nil {
				t.Fatalf("SealBinary: %v", err)
			}
			ptBin, err := opener.OpenBinary(wire, aad)
			if err != nil || !bytes.Equal(ptBin, payload[:4096]) {
				t.Fatalf("OpenBinary failed: %v", err)
			}
			tampered := append([]byte(nil), wire...)
			tampered[len(tampered)-1] ^= 0x80
			if _, err := opener.OpenBinary(tampered, aad); err == nil {
				t.Fatalf("tampered binary envelope unexpectedly opened")
			}

			// 3. Stream & Parallel Stream cross-compatibility
			var encStream bytes.Buffer
			if _, err := sealer.SealStreamParallel(&encStream, bytes.NewReader(payload), aad, 4); err != nil {
				t.Fatalf("SealStreamParallel: %v", err)
			}
			var decStream bytes.Buffer
			if _, err := opener.OpenStream(&decStream, bytes.NewReader(encStream.Bytes()), aad); err != nil {
				t.Fatalf("OpenStream: %v", err)
			}
			if !bytes.Equal(decStream.Bytes(), payload) {
				t.Fatalf("stream payload mismatch")
			}
			var decPar bytes.Buffer
			if _, err := opener.OpenStreamParallel(&decPar, bytes.NewReader(encStream.Bytes()), aad, 4); err != nil {
				t.Fatalf("OpenStreamParallel: %v", err)
			}
			if !bytes.Equal(decPar.Bytes(), payload) {
				t.Fatalf("parallel stream payload mismatch")
			}

			// 4. Session round-trip
			hs, tx, err := sealer.NewSession(aad)
			if err != nil {
				t.Fatalf("NewSession: %v", err)
			}
			rx, err := opener.OpenSession(hs, aad)
			if err != nil {
				t.Fatalf("OpenSession: %v", err)
			}
			msgWire, err := tx.EncryptAppend(nil, []byte("classified-packet"), []byte("seq-meta"))
			if err != nil {
				t.Fatalf("EncryptAppend: %v", err)
			}
			msgOut, err := rx.DecryptAppend(nil, msgWire, []byte("seq-meta"))
			if err != nil || string(msgOut) != "classified-packet" {
				t.Fatalf("DecryptAppend failed: %v", err)
			}
			tx.Close()
			rx.Close()
		})
	}
}

func TestCrossSuiteRejection(t *testing.T) {
	privML, _, _ := GenerateKeyPairWithSuite(SuiteMLKEM1024)
	_, pubSM, _ := GenerateKeyPairWithSuite(SuiteSMAUGT5)
	_, pubNT, _ := GenerateKeyPairWithSuite(SuiteNTRUPlus1152)

	opML, _ := NewOpener(privML)
	seSM, _ := NewSealer(pubSM)
	seNT, _ := NewSealer(pubNT)

	wireSM, _ := seSM.SealBinary([]byte("hello"), nil)
	if _, err := opML.OpenBinary(wireSM, nil); err == nil {
		t.Fatalf("ML-KEM opener accepted SMAUG-T5 envelope")
	}
	wireNT, _ := seNT.SealBinary([]byte("hello"), nil)
	if _, err := opML.OpenBinary(wireNT, nil); err == nil {
		t.Fatalf("ML-KEM opener accepted NTRU+1152 envelope")
	}
}

func TestParseSuiteAliases(t *testing.T) {
	cases := map[string]KEMSuite{
		"":             SuiteMLKEM1024,
		"ml-kem-1024":  SuiteMLKEM1024,
		"mlkem1024":    SuiteMLKEM1024,
		"smaug-t1":     SuiteSMAUGT1,
		"smaugt3":      SuiteSMAUGT3,
		"smaug-t5":     SuiteSMAUGT5,
		"smaug-t":      SuiteSMAUGT5,
		"ntru+768":     SuiteNTRUPlus768,
		"ntruplus864":  SuiteNTRUPlus864,
		"ntru+1152":    SuiteNTRUPlus1152,
		"ntruplus1152": SuiteNTRUPlus1152,
	}
	for in, want := range cases {
		got, err := ParseSuite(in)
		if err != nil || got != want {
			t.Fatalf("ParseSuite(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ParseSuite("unknown-kem"); err == nil {
		t.Fatalf("expected error for unknown suite")
	}
}

func BenchmarkSuitesBinary4KB(b *testing.B) {
	payload := make([]byte, 4096)
	aad := []byte("bench-suite")
	for _, suite := range []KEMSuite{SuiteMLKEM1024, SuiteNTRUPlus1152, SuiteSMAUGT5} {
		priv, pub, err := GenerateKeyPairWithSuite(suite)
		if err != nil {
			b.Fatal(err)
		}
		sealer, _ := NewSealer(pub)
		opener, _ := NewOpener(priv)
		b.Run(string(suite)+"/1Core", func(b *testing.B) {
			b.ReportAllocs()
			wBuf := make([]byte, 0, sealer.HeaderSize()+len(payload)+wireGCMTagLen)
			pBuf := make([]byte, 0, len(payload))
			for i := 0; i < b.N; i++ {
				w, err := sealer.SealBinaryAppend(wBuf[:0], payload, aad)
				if err != nil {
					b.Fatal(err)
				}
				if _, err := opener.OpenBinaryAppend(pBuf[:0], w, aad); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(string(suite)+"/Parallel", func(b *testing.B) {
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				wBuf := make([]byte, 0, sealer.HeaderSize()+len(payload)+wireGCMTagLen)
				pBuf := make([]byte, 0, len(payload))
				for pb.Next() {
					w, err := sealer.SealBinaryAppend(wBuf[:0], payload, aad)
					if err != nil {
						b.Fatal(err)
					}
					if _, err := opener.OpenBinaryAppend(pBuf[:0], w, aad); err != nil {
						b.Fatal(err)
					}
				}
			})
		})
	}
}
