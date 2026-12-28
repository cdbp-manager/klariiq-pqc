package ntruplus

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

// nistDRBG implements the NIST AES-256-CTR DRBG used by official KpqC / NIST PQC KAT vectors.
type nistDRBG struct {
	key [32]byte
	v   [16]byte
}

func newNISTDRBG(seed []byte) *nistDRBG {
	d := &nistDRBG{}
	d.update(seed[:48])
	return d
}

func aes256ECB(key, in, out []byte) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	blk.Encrypt(out, in)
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
	rem := len(p)
	off := 0
	for rem > 0 {
		d.incV()
		aes256ECB(d.key[:], d.v[:], block[:])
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
	variants := []Variant{NTRUPlus768, NTRUPlus864, NTRUPlus1152}
	for _, v := range variants {
		p := GetParams(v)
		t.Run(p.Name, func(t *testing.T) {
			dk, ek, err := GenerateKey(v)
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			if len(ek.Bytes()) != p.PublicKeySize {
				t.Fatalf("pk size %d != %d", len(ek.Bytes()), p.PublicKeySize)
			}
			if len(dk.Bytes()) != p.SecretKeySize {
				t.Fatalf("sk size %d != %d", len(dk.Bytes()), p.SecretKeySize)
			}

			// Re-parse from serialized bytes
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

			// Tamper ciphertext -> must fail
			badCT := append([]byte(nil), ct...)
			badCT[len(badCT)/2] ^= 0x01
			if _, err := dk2.Decapsulate(badCT); err == nil {
				t.Fatalf("tampered ciphertext unexpectedly succeeded")
			}
		})
	}
}

type katEntry struct {
	count int
	seed  []byte
	pk    []byte
	sk    []byte
	ct    []byte
	ss    []byte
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

// TestEmbeddedOfficialKATCount0 verifies the official KpqC NTRU+ count=0 KAT
// vector for all 3 variants out-of-the-box without requiring external .rsp files.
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
			NTRUPlus768,
			"f8543b8967ddef23d3bf36b923ead9e18305879b653d8eab3d804a9b415ee3d1",
			"a53c35eefbf6e217d414bbeadd9e914b32c36b7ec5f2e88b883cca9d699b0af8",
			"b63d68b34ac6576b3d13105584a75ac5259b3ba8d7be3c30f4c162728f1f5722",
			"d7dcaf23d56c53754d3760b0ebe4ae5a2eb631faf12a86f3d39396a05fdab418",
		},
		{
			NTRUPlus864,
			"b2997afd0aba8e87ae52792d48a21c3b4d37ad6c44a60068c86bb1dea68209be",
			"eba7fe9b0bafec15241a9abb326868f0d68b75456a2704dcc77a4d2258f67d07",
			"a1df7078056a94ff45d84044131a83e90a0ada2e9720883c6ef1e685adb20990",
			"b87b0a55d1149e92e2238ec7eeb03daa33d2d44c6b8309c8d5a77b79b82bad3e",
		},
		{
			NTRUPlus1152,
			"ed357dd74ff8bd298ba90960b601847c77f2c9019dc9be2533d147e98332958f",
			"afced9654ca94d94ca480a6a97fc88355c68f2c09294e24d927c1e72adb85f6b",
			"8c996a469f04b2460315639a51f415defc1566616a466121f2a8d92024c60be1",
			"5ac1623fab91fb4a0a79cbc951cde6716997cb15634034d83818dfbcd742a2cc",
		},
	}

	for _, tc := range cases {
		p := GetParams(tc.v)
		t.Run(p.Name, func(t *testing.T) {
			drbg := newNISTDRBG(seed)
			dk, ek, err := generateKeyFromReader(tc.v, drbg)
			if err != nil {
				t.Fatalf("keygen: %v", err)
			}
			pkHash := sha256.Sum256(ek.Bytes())
			skHash := sha256.Sum256(dk.Bytes())
			if hex.EncodeToString(pkHash[:]) != tc.pkSHA256 {
				t.Fatalf("pk sha256 mismatch")
			}
			if hex.EncodeToString(skHash[:]) != tc.skSHA256 {
				t.Fatalf("sk sha256 mismatch")
			}

			coins := make([]byte, p.N/8)
			_, _ = drbg.Read(coins)
			ss, ct := ek.encapsulateDerand(coins)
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

// TestOfficialKATs verifies all 100 official KpqC NTRU+ KAT vectors per variant
// when NTRUPLUS_KAT_DIR points to the official ntruplus/KAT directory.
func TestOfficialKATs(t *testing.T) {
	katDir := os.Getenv("NTRUPLUS_KAT_DIR")
	if katDir == "" {
		t.Skip("set NTRUPLUS_KAT_DIR to run full 300-vector official KpqC KAT verification")
	}

	cases := []struct {
		v    Variant
		file string
	}{
		{NTRUPlus768, filepath.Join(katDir, "NTRU+768", "PQCkemKAT_2336.rsp")},
		{NTRUPlus864, filepath.Join(katDir, "NTRU+864", "PQCkemKAT_2624.rsp")},
		{NTRUPlus1152, filepath.Join(katDir, "NTRU+1152", "PQCkemKAT_3488.rsp")},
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
				dk, ek, err := generateKeyFromReader(tc.v, drbg)
				if err != nil {
					t.Fatalf("vec %d keygen: %v", i, err)
				}
				if !bytes.Equal(ek.Bytes(), e.pk) {
					t.Fatalf("vec %d pk mismatch", i)
				}
				if !bytes.Equal(dk.Bytes(), e.sk) {
					t.Fatalf("vec %d sk mismatch", i)
				}

				coins := make([]byte, p.N/8)
				_, _ = drbg.Read(coins)
				ss, ct := ek.encapsulateDerand(coins)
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

func BenchmarkNTRUPlus1152(b *testing.B) {
	dk, ek, err := GenerateKey(NTRUPlus1152)
	if err != nil {
		b.Fatal(err)
	}
	_, ct := ek.Encapsulate()

	b.Run("KeyGen", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_, _, err := GenerateKey(NTRUPlus1152)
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
