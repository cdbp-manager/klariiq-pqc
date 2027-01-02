package pqc

import (
	"bytes"
	"io"
	"testing"
)

// FuzzOpenBinaryAndStream verifies that arbitrary malformed wire inputs never panic
// OpenBinary, OpenSession, or OpenStream.
func FuzzOpenBinaryAndStream(f *testing.F) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		f.Fatal(err)
	}
	sealer, err := NewSealer(pub)
	if err != nil {
		f.Fatal(err)
	}
	opener, err := NewOpener(priv)
	if err != nil {
		f.Fatal(err)
	}

	validEnv, err := sealer.SealBinary([]byte("seed payload"), []byte("fuzz-aad"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(validEnv)
	f.Add([]byte{})
	f.Add([]byte("KPQC"))

	var streamBuf bytes.Buffer
	if _, err := sealer.SealStream(&streamBuf, bytes.NewReader([]byte("stream seed")), []byte("fuzz-aad")); err != nil {
		f.Fatal(err)
	}
	f.Add(streamBuf.Bytes())

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = opener.OpenBinary(data, []byte("fuzz-aad"))
		if sess, err := opener.OpenSession(data, []byte("fuzz-aad")); err == nil && sess != nil {
			sess.Close()
		}
		_, _ = opener.OpenStream(io.Discard, bytes.NewReader(data), []byte("fuzz-aad"))
	})
}
