package ntruplus

import (
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"errors"
	"io"
)

var (
	ErrInvalidVariant    = errors.New("ntruplus: unsupported parameter set")
	ErrInvalidPublicKey  = errors.New("ntruplus: invalid public key")
	ErrInvalidSecretKey  = errors.New("ntruplus: invalid secret key")
	ErrInvalidCiphertext = errors.New("ntruplus: invalid ciphertext")
	ErrDecapsFailed      = errors.New("ntruplus: decapsulation failed")
)

func shake256Domain(dst []byte, domain byte, msg []byte) {
	h := sha3.NewSHAKE256()
	var d [1]byte
	d[0] = domain
	_, _ = h.Write(d[:])
	_, _ = h.Write(msg)
	_, _ = h.Read(dst)
}

func hashF(dst, pk []byte) { shake256Domain(dst, 0x00, pk) }
func hashG(dst, in []byte) { shake256Domain(dst, 0x01, in) }
func hashH(dst, in []byte) { shake256Domain(dst, 0x02, in) }

func genFDerand(f, finv *poly, buf, coins []byte, p *Params) bool {
	h := sha3.NewSHAKE256()
	_, _ = h.Write(coins[:symBytes])
	_, _ = h.Read(buf[:p.N/4])
	polyCBD1(f, buf[:p.N/4], p.N)
	polyTriple(f, p.N)
	f[0]++
	polyNTT(f, p)
	return polyBaseInv(finv, f, p)
}

func genGDerand(g, ginv *poly, buf, coins []byte, p *Params) bool {
	h := sha3.NewSHAKE256()
	_, _ = h.Write(coins[:symBytes])
	_, _ = h.Read(buf[:p.N/4])
	polyCBD1(g, buf[:p.N/4], p.N)
	polyTriple(g, p.N)
	polyNTT(g, p)
	return polyBaseInv(ginv, g, p)
}

// EncapsulationKey holds a pre-validated, pre-unpacked NTRU+ public key.
// Safe for concurrent use across goroutines without locking.
type EncapsulationKey struct {
	p     *Params
	pkRaw []byte
	h     poly
	hpk   [symBytes]byte
}

// DecapsulationKey holds a pre-validated, pre-unpacked NTRU+ secret key.
// Safe for concurrent use across goroutines without locking.
type DecapsulationKey struct {
	p     *Params
	skRaw []byte
	f     poly
	hinv  poly
	hpk   [symBytes]byte
}

// GenerateKeyFromReader deterministically generates an NTRU+ key pair from r (e.g. a SHAKE256 XOF).
func GenerateKeyFromReader(v Variant, r io.Reader) (*DecapsulationKey, *EncapsulationKey, error) {
	return generateKeyFromReader(v, r)
}

// GenerateKey generates a fresh NTRU+ key pair for the requested variant using
// crypto/rand.
func GenerateKey(v Variant) (*DecapsulationKey, *EncapsulationKey, error) {
	return generateKeyFromReader(v, rand.Reader)
}

func generateKeyFromReader(v Variant, r io.Reader) (*DecapsulationKey, *EncapsulationKey, error) {
	p := GetParams(v)
	if p == nil {
		return nil, nil, ErrInvalidVariant
	}

	var coins [symBytes]byte
	var buf [maxN / 4]byte
	var f, finv, g, ginv, h, hinv poly

	defer func() {
		clear(coins[:])
		clear(buf[:])
		clear(f[:])
		clear(finv[:])
		clear(g[:])
		clear(ginv[:])
	}()

	for {
		if _, err := io.ReadFull(r, coins[:]); err != nil {
			return nil, nil, err
		}
		if genFDerand(&f, &finv, buf[:], coins[:], p) {
			break
		}
	}
	for {
		if _, err := io.ReadFull(r, coins[:]); err != nil {
			return nil, nil, err
		}
		if genGDerand(&g, &ginv, buf[:], coins[:], p) {
			break
		}
	}

	polyBaseMul(&h, &g, &finv, p)
	polyBaseMul(&hinv, &f, &ginv, p)

	pk := make([]byte, p.PublicKeySize)
	sk := make([]byte, p.SecretKeySize)
	polyToBytes(pk, &h, p.N)
	polyToBytes(sk[:p.PolyBytes], &f, p.N)
	polyToBytes(sk[p.PolyBytes:2*p.PolyBytes], &hinv, p.N)

	var hpk [symBytes]byte
	hashF(hpk[:], pk)
	copy(sk[2*p.PolyBytes:], hpk[:])

	ek := &EncapsulationKey{
		p:     p,
		pkRaw: pk,
		h:     h,
		hpk:   hpk,
	}
	dk := &DecapsulationKey{
		p:     p,
		skRaw: sk,
		f:     f,
		hinv:  hinv,
		hpk:   hpk,
	}
	return dk, ek, nil
}

// NewEncapsulationKey parses and validates a serialized NTRU+ public key.
func NewEncapsulationKey(v Variant, pk []byte) (*EncapsulationKey, error) {
	p := GetParams(v)
	if p == nil {
		return nil, ErrInvalidVariant
	}
	if len(pk) != p.PublicKeySize {
		return nil, ErrInvalidPublicKey
	}
	var h poly
	if !polyFromBytes(&h, pk, p.N) {
		return nil, ErrInvalidPublicKey
	}
	raw := make([]byte, len(pk))
	copy(raw, pk)
	var hpk [symBytes]byte
	hashF(hpk[:], raw)
	return &EncapsulationKey{
		p:     p,
		pkRaw: raw,
		h:     h,
		hpk:   hpk,
	}, nil
}

// NewDecapsulationKey parses and validates a serialized NTRU+ secret key.
func NewDecapsulationKey(v Variant, sk []byte) (*DecapsulationKey, error) {
	p := GetParams(v)
	if p == nil {
		return nil, ErrInvalidVariant
	}
	if len(sk) != p.SecretKeySize {
		return nil, ErrInvalidSecretKey
	}
	var f, hinv poly
	if !polyFromBytes(&f, sk[:p.PolyBytes], p.N) || !polyFromBytes(&hinv, sk[p.PolyBytes:2*p.PolyBytes], p.N) {
		clear(f[:])
		clear(hinv[:])
		return nil, ErrInvalidSecretKey
	}
	raw := make([]byte, len(sk))
	copy(raw, sk)
	var hpk [symBytes]byte
	copy(hpk[:], raw[2*p.PolyBytes:])
	return &DecapsulationKey{
		p:     p,
		skRaw: raw,
		f:     f,
		hinv:  hinv,
		hpk:   hpk,
	}, nil
}

// Bytes returns a copy of the serialized public key.
func (ek *EncapsulationKey) Bytes() []byte {
	out := make([]byte, len(ek.pkRaw))
	copy(out, ek.pkRaw)
	return out
}

// Params returns the parameter metadata for this encapsulation key.
func (ek *EncapsulationKey) Params() *Params { return ek.p }

// Bytes returns a copy of the serialized secret key.
func (dk *DecapsulationKey) Bytes() []byte {
	out := make([]byte, len(dk.skRaw))
	copy(out, dk.skRaw)
	return out
}

// Close wipes sensitive secret key material from memory.
func (dk *DecapsulationKey) Close() {
	clear(dk.skRaw)
	clear(dk.f[:])
	clear(dk.hinv[:])
	clear(dk.hpk[:])
}

// Params returns the parameter metadata for this decapsulation key.
func (dk *DecapsulationKey) Params() *Params { return dk.p }

// EncapsulateTo writes the 32-byte shared secret into ssDst and ciphertext into ctDst
// with zero heap allocations.
func (ek *EncapsulationKey) EncapsulateTo(ssDst, ctDst []byte) error {
	if len(ssDst) < ssBytes || len(ctDst) < ek.p.CiphertextSize {
		return ErrInvalidCiphertext
	}
	var coins [maxN / 8]byte
	defer clear(coins[:])
	if _, err := io.ReadFull(rand.Reader, coins[:ek.p.N/8]); err != nil {
		return err
	}
	ek.encapsulateDerandInto(ssDst[:ssBytes], ctDst[:ek.p.CiphertextSize], coins[:ek.p.N/8])
	return nil
}

// Encapsulate generates a 32-byte shared secret and ciphertext using crypto/rand.
func (ek *EncapsulationKey) Encapsulate() (sharedKey, ciphertext []byte) {
	var coins [maxN / 8]byte
	defer clear(coins[:])
	if _, err := io.ReadFull(rand.Reader, coins[:ek.p.N/8]); err != nil {
		panic("ntruplus: crypto/rand failed: " + err.Error())
	}
	return ek.encapsulateDerand(coins[:ek.p.N/8])
}

func (ek *EncapsulationKey) encapsulateDerand(coins []byte) (sharedKey, ciphertext []byte) {
	ct := make([]byte, ek.p.CiphertextSize)
	ss := make([]byte, ssBytes)
	ek.encapsulateDerandInto(ss, ct, coins)
	return ss, ct
}

func (ek *EncapsulationKey) encapsulateDerandInto(ss, ct, coins []byte) {
	p := ek.p
	n := p.N
	n8 := n / 8
	n4 := n / 4

	var msg [maxN/8 + symBytes]byte
	var buf0 [ssBytes + maxN/4]byte
	var buf1 [maxPolySz]byte
	var c, r, m poly
	defer func() {
		clear(msg[:])
		clear(buf0[:])
		clear(buf1[:])
		clear(r[:])
		clear(m[:])
	}()

	copy(msg[:n8], coins[:n8])
	copy(msg[n8:n8+symBytes], ek.hpk[:])
	hashH(buf0[:ssBytes+n4], msg[:n8+symBytes])

	polyCBD1(&r, buf0[ssBytes:ssBytes+n4], n)
	polyNTT(&r, p)

	polyToBytes(buf1[:p.PolyBytes], &r, n)
	hashG(buf1[:n4], buf1[:p.PolyBytes])
	polySOTPEncode(&m, msg[:n8], buf1[:n4], n)
	polyNTT(&m, p)

	polyBaseMul(&c, &ek.h, &r, p)
	polyAdd(&c, &c, &m, n)

	polyToBytes(ct, &c, n)
	copy(ss, buf0[:ssBytes])
}

// DecapsulateTo recovers the 32-byte shared secret into ssDst with zero heap allocations.
func (dk *DecapsulationKey) DecapsulateTo(ssDst, ciphertext []byte) error {
	p := dk.p
	if len(ciphertext) != p.CiphertextSize || len(ssDst) < ssBytes {
		return ErrInvalidCiphertext
	}

	n := p.N
	n8 := n / 8
	n4 := n / 4

	var msg [maxN/8 + symBytes]byte
	var buf0 [maxPolySz]byte
	var buf1 [maxPolySz]byte
	var buf2 [ssBytes + maxN/4]byte
	var c, r0, r1, m0, m1 poly
	defer func() {
		clear(msg[:])
		clear(buf0[:])
		clear(buf1[:])
		clear(buf2[:])
		clear(c[:])
		clear(r0[:])
		clear(r1[:])
		clear(m0[:])
		clear(m1[:])
	}()

	if !polyFromBytes(&c, ciphertext, n) {
		return ErrDecapsFailed
	}

	polyBaseMul(&m0, &c, &dk.f, p)
	polyInvNTT(&m0, p)
	polyCrepMod3(&m0, n)

	m1 = m0
	polyNTT(&m1, p)
	polySub(&c, &c, &m1, n)
	polyBaseMul(&r1, &c, &dk.hinv, p)

	polyToBytes(buf0[:p.PolyBytes], &r1, n)
	hashG(buf1[:n4], buf0[:p.PolyBytes])
	fail := polySOTPDecode(msg[:n8], &m0, buf1[:n4], n)

	copy(msg[n8:n8+symBytes], dk.hpk[:])
	hashH(buf2[:ssBytes+n4], msg[:n8+symBytes])

	polyCBD1(&r0, buf2[ssBytes:ssBytes+n4], n)
	polyNTT(&r0, p)
	polyToBytes(buf1[:p.PolyBytes], &r0, n)

	eq := subtle.ConstantTimeCompare(buf0[:p.PolyBytes], buf1[:p.PolyBytes])
	fail |= uint8(1 - eq)

	if fail != 0 {
		return ErrDecapsFailed
	}

	copy(ssDst[:ssBytes], buf2[:ssBytes])
	return nil
}

// Decapsulate recovers the 32-byte shared secret from ciphertext.
// Returns ErrDecapsFailed if ciphertext is malformed or fails FO re-encryption verification.
func (dk *DecapsulationKey) Decapsulate(ciphertext []byte) ([]byte, error) {
	ss := make([]byte, ssBytes)
	if err := dk.DecapsulateTo(ss, ciphertext); err != nil {
		return nil, err
	}
	return ss, nil
}
