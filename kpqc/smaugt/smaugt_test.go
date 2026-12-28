package smaugt

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type nistDRBG struct {
	key [32]byte
	v   [16]byte
}

func newNISTDRBG(seed []byte) *nistDRBG {
	d := &nistDRBG{}
	d.update(seed[:48])
	return d
}

func (d *nistDRBG) incV() {
	for j := 15; j >= 0; j-- {
		if d.v[j] == 0xff {
			d.v[j] = 0x00
		} else {
			d.v[j]++
			break
		}
	}
}

func (d *nistDRBG) update(provided []byte) {
	var temp [48]byte
	var blk cipher.Block
	blk, _ = aes.NewCipher(d.key[:])
	for i := 0; i < 3; i++ {
		d.incV()
		blk.Encrypt(temp[16*i:16*(i+1)], d.v[:])
	}
	if provided != nil {
		for i := 0; i < 48; i++ {
			temp[i] ^= provided[i]
		}
	}
	copy(d.key[:], temp[:32])
	copy(d.v[:], temp[32:48])
}

func (d *nistDRBG) Read(p []byte) (int, error) {
	var block [16]byte
	blk, _ := aes.NewCipher(d.key[:])
	rem := len(p)
	off := 0
	for rem > 0 {
		d.incV()
		blk.Encrypt(block[:], d.v[:])
		if rem > 15 {
			copy(p[off:off+16], block[:])
			off += 16
			rem -= 16
		} else {
			copy(p[off:off+rem], block[:rem])
			rem = 0
		}
	}
	d.update(nil)
	return len(p), nil
}

func TestRoundTripAllVariants(t *testing.T) {
	variants := []Variant{SMAUGT1, SMAUGT3, SMAUGT5}
	for _, v := range variants {
		p := GetParams(v)
		t.Run(p.Name, func(t *testing.T) {
			dk, ek, err := GenerateKeyPair(v)
			if err != nil {
				t.Fatalf("GenerateKeyPair: %v", err)
			}
			if len(ek.Bytes()) != p.PublicKeySize {
				t.Fatalf("pk size %d != %d", len(ek.Bytes()), p.PublicKeySize)
			}
			if len(dk.Bytes()) != p.SecretKeySize {
				t.Fatalf("sk size %d != %d", len(dk.Bytes()), p.SecretKeySize)
			}

			ek2, err := NewEncapsulationKey(v, ek.Bytes())
			if err != nil {
				t.Fatalf("NewEncapsulationKey: %v", err)
			}
			dk2, err := NewDecapsulationKey(v, dk.Bytes())
			if err != nil {
				t.Fatalf("NewDecapsulationKey: %v", err)
			}

			ss1, ct := ek2.Encapsulate()
			if len(ct) != p.CiphertextSize {
				t.Fatalf("ct size %d != %d", len(ct), p.CiphertextSize)
			}
			ss2, err := dk2.Decapsulate(ct)
			if err != nil {
				t.Fatalf("Decapsulate: %v", err)
			}
			if !bytes.Equal(ss1, ss2) {
				t.Fatalf("shared secret mismatch")
			}

			// Implicit rejection on tampered ciphertext: must NOT equal ss1
			badCT := append([]byte(nil), ct...)
			badCT[len(badCT)/2] ^= 0x01
			ssBad, err := dk2.Decapsulate(badCT)
			if err != nil {
				t.Fatalf("Decapsulate tampered unexpected err: %v", err)
			}
			if bytes.Equal(ss1, ssBad) {
				t.Fatalf("tampered ciphertext yielded identical shared secret")
			}
		})
	}
}

type katEntry struct {
	seed []byte
	pk   []byte
	sk   []byte
	ct   []byte
	ss   []byte
}

func parseKATFile(t *testing.T, path string) []katEntry {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open KAT %s: %v", path, err)
	}
	defer f.Close()

	var entries []katEntry
	var cur katEntry
	has := false
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "count":
			if has {
				entries = append(entries, cur)
			}
			cur = katEntry{}
			has = true
		case "seed":
			cur.seed, _ = hex.DecodeString(v)
		case "pk":
			cur.pk, _ = hex.DecodeString(v)
		case "sk":
			cur.sk, _ = hex.DecodeString(v)
		case "ct":
			cur.ct, _ = hex.DecodeString(v)
		case "ss":
			cur.ss, _ = hex.DecodeString(v)
		}
	}
	if has {
		entries = append(entries, cur)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan KAT: %v", err)
	}
	return entries
}

// TestEmbeddedOfficialKATCount0 verifies the official KpqC SMAUG-T v1.1.1 count=0
// KAT vector for all 3 variants out-of-the-box without requiring external .rsp files.
func TestEmbeddedOfficialKATCount0(t *testing.T) {
	const seedHex = "061550234D158C5EC95595FE04EF7A25767F2E24CC2BC479D09D86DC9ABCFDE7056A8C266F9EF97ED08541DBD2E1FFA1"
	seed, _ := hex.DecodeString(seedHex)

	cases := []struct {
		v        Variant
		pkSHA256 string
		skSHA256 string
		ctSHA256 string
		ssHex    string
	}{
		{
			SMAUGT1,
			"72c2e9aa2cdc9b0b7768c146ec8b023f13ac33c810b55ca1ebca2fa5cc6e4e25",
			"4f66078d8b5e395f87f773fac70d0b3736fcc4962cc22918142931378711fdc1",
			"14757089ba4d236f713eaa1abae50c9447b7f6fd0c068f4284a0524c4720a35a",
			"0aace998e3078284cc2b20c1f85630b219ac3db8aae226bd43c3c72f78062985",
		},
		{
			SMAUGT3,
			"d7fd4302f60e7e815d88519563e7d309d5db32cb48f2b92171082c7a85d0dcbf",
			"2e0b6abea96a1b481b5a84365881252b0e8f218a8713be90f5e2d6cb805b34aa",
			"186959fedbdf04605e8bbccb8dc5c6d386430c1c8a43efb465936912a1a012f1",
			"7573b31c741866f6d4169a3501e534b87f7e664b06aa2e6a0f0c6fc61a1b838f",
		},
		{
			SMAUGT5,
			"8a3712ffcbe61024c80a7d7b6f8b45b14d44f4cacbf419d6f771ddb0a2f74525",
			"baa68d18cad5528a99ef342207aa8025a5871d58d3d3d17c2a108c60995a1c5a",
			"5499a44802ce2b830a5cb0285de750d636d53c76ddf774485f22f79bfe23912d",
			"dfce85d9bf27cb13c2d0adfd7fa587f1d6e7de0c2129d8120cf3e5ed21bfa616",
		},
	}

	for _, tc := range cases {
		p := GetParams(tc.v)
		t.Run(p.Name, func(t *testing.T) {
			drbg := newNISTDRBG(seed)
			var d [tBytes]byte
			var kseed [cryptoBytes]byte
			_, _ = drbg.Read(d[:])
			_, _ = drbg.Read(kseed[:])

			dk := generateKeyInternal(p, d[:], kseed[:])
			ek := dk.EncapsulationKey()
			pkHash := sha256.Sum256(ek.Bytes())
			skHash := sha256.Sum256(dk.Bytes())
			if hex.EncodeToString(pkHash[:]) != tc.pkSHA256 {
				t.Fatalf("pk sha256 mismatch")
			}
			if hex.EncodeToString(skHash[:]) != tc.skSHA256 {
				t.Fatalf("sk sha256 mismatch")
			}

			var mu [msgBytes]byte
			_, _ = drbg.Read(mu[:])
			ss, ct := ek.encapsulateInternal(mu[:])
			ctHash := sha256.Sum256(ct)
			if hex.EncodeToString(ctHash[:]) != tc.ctSHA256 {
				t.Fatalf("ct sha256 mismatch")
			}
			if hex.EncodeToString(ss) != tc.ssHex {
				t.Fatalf("ss mismatch")
			}

			ss2, err := dk.Decapsulate(ct)
			if err != nil || !bytes.Equal(ss, ss2) {
				t.Fatalf("decaps mismatch: %v", err)
			}
		})
	}
}

// TestOfficialKATs verifies all 100 official KpqC SMAUG-T v1.1.1 KAT vectors per variant
// when SMAUGT_KAT_DIR points to the official SMAUG-T-1.1.1/kat directory.
func TestOfficialKATs(t *testing.T) {
	katDir := os.Getenv("SMAUGT_KAT_DIR")
	if katDir == "" {
		t.Skip("set SMAUGT_KAT_DIR to run full 300-vector official KpqC KAT verification")
	}

	cases := []struct {
		v    Variant
		file string
	}{
		{SMAUGT1, filepath.Join(katDir, "PQCkemKAT_smaugt_mode1.rsp")},
		{SMAUGT3, filepath.Join(katDir, "PQCkemKAT_smaugt_mode3.rsp")},
		{SMAUGT5, filepath.Join(katDir, "PQCkemKAT_smaugt_mode5.rsp")},
	}

	for _, tc := range cases {
		p := GetParams(tc.v)
		t.Run(p.Name, func(t *testing.T) {
			entries := parseKATFile(t, tc.file)
			if len(entries) != 100 {
				t.Fatalf("expected 100 KAT vectors, got %d", len(entries))
			}
			for i, e := range entries {
				drbg := newNISTDRBG(e.seed)
				var d [tBytes]byte
				var seed [cryptoBytes]byte
				_, _ = drbg.Read(d[:])
				_, _ = drbg.Read(seed[:])

				dk := generateKeyInternal(p, d[:], seed[:])
				ek := dk.EncapsulationKey()

				if !bytes.Equal(ek.Bytes(), e.pk) {
					t.Fatalf("vec %d pk mismatch\ngot:  %x\nwant: %x", i, ek.Bytes()[:32], e.pk[:32])
				}
				if !bytes.Equal(dk.Bytes(), e.sk) {
					t.Fatalf("vec %d sk mismatch", i)
				}

				var mu [msgBytes]byte
				_, _ = drbg.Read(mu[:])
				ss, ct := ek.encapsulateInternal(mu[:])
				if !bytes.Equal(ct, e.ct) {
					t.Fatalf("vec %d ct mismatch", i)
				}
				if !bytes.Equal(ss, e.ss) {
					t.Fatalf("vec %d ss mismatch", i)
				}

				ssDec, err := dk.Decapsulate(ct)
				if err != nil {
					t.Fatalf("vec %d decaps err: %v", i, err)
				}
				if !bytes.Equal(ssDec, e.ss) {
					t.Fatalf("vec %d decaps ss mismatch", i)
				}
			}
			t.Logf("PASS: %d/100 official %s KAT vectors matched bit-for-bit", len(entries), p.Name)
		})
	}
}

func BenchmarkSMAUGT5(b *testing.B) {
	dk, ek, err := GenerateKeyPair(SMAUGT5)
	if err != nil {
		b.Fatal(err)
	}
	_, ct := ek.Encapsulate()

	b.Run("KeyGen", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_, _, err := GenerateKeyPair(SMAUGT5)
			if err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Encaps", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_, _ = ek.Encapsulate()
		}
	})
	b.Run("Decaps", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_, err := dk.Decapsulate(ct)
			if err != nil {
				b.Fatal(err)
			}
		}
	})
}
