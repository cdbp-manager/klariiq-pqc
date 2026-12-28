package smaugt

import (
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"errors"
	"io"
)

var (
	ErrInvalidVariant    = errors.New("smaugt: unsupported parameter set")
	ErrInvalidPublicKey  = errors.New("smaugt: invalid public key")
	ErrInvalidSecretKey  = errors.New("smaugt: invalid secret key")
	ErrInvalidCiphertext = errors.New("smaugt: invalid ciphertext")
)

func hashH(in []byte) [32]byte {
	return sha3.Sum256(in)
}

func hashG(out, in1, in2 []byte) {
	h := sha3.NewSHAKE256()
	_, _ = h.Write(in1)
	_, _ = h.Write(in2)
	_, _ = h.Read(out)
}

func expandA(A *[maxK]polyvec, seed []byte, p *Params) {
	var buf [maxPKPolyBytes]byte
	var extSeed [pkSeedBytes + 2]byte
	copy(extSeed[:pkSeedBytes], seed[:pkSeedBytes])
	for i := 0; i < p.K; i++ {
		for j := 0; j < p.K; j++ {
			extSeed[32] = byte(i)
			extSeed[33] = byte(j)
			h := sha3.NewSHAKE128()
			_, _ = h.Write(extSeed[:])
			_, _ = h.Read(buf[:p.PKPolyBytes])
			unpackRingQ(&A[i][j], buf[:p.PKPolyBytes], p)
		}
	}
}

func expandS(sk *polyvec, seed []byte, p *Params) {
	var extSeed [cryptoBytes + 2]byte
	copy(extSeed[:cryptoBytes], seed[:cryptoBytes])
	for i := 0; i < p.K; i++ {
		extSeed[cryptoBytes] = byte(i * p.K)
		var j byte
		for {
			extSeed[cryptoBytes+1] = j
			j++
			if hwtSample(&sk[i], extSeed[:], p.HS) {
				break
			}
		}
	}
}

func expandR(r *polyvec, seed []byte, p *Params) {
	var buf [maxCBDSeed]byte
	var extSeed [deltaBytes + 1]byte
	copy(extSeed[:deltaBytes], seed[:deltaBytes])
	for i := 0; i < p.K; i++ {
		extSeed[deltaBytes] = byte(i)
		h := sha3.NewSHAKE256()
		_, _ = h.Write(extSeed[:])
		_, _ = h.Read(buf[:p.CBDSeedBytes])
		spCBD(&r[i], buf[:p.CBDSeedBytes], p.Variant)
	}
}

// EncapsulationKey holds a pre-expanded SMAUG-T public key (matrix A, vector b, H(pk)).
// Pre-expanding matrix A eliminates repeated SHAKE128 expansion on every encapsulation.
// Safe for concurrent use across goroutines without locking.
type EncapsulationKey struct {
	p     *Params
	pkRaw []byte
	A     [maxK]polyvec
	b     polyvec
	hpk   [32]byte
}

// DecapsulationKey holds a pre-expanded SMAUG-T secret key and embedded public key.
// Safe for concurrent use across goroutines without locking.
type DecapsulationKey struct {
	p     *Params
	skRaw []byte
	s     polyvec
	d     [tBytes]byte
	ek    *EncapsulationKey
}

// GenerateKey generates a fresh SMAUG-T key pair using crypto/rand.
func GenerateKey(v Variant) (*DecapsulationKey, *EncapsulationKey, error) {
	p := GetParams(v)
	if p == nil {
		return nil, nil, ErrInvalidVariant
	}
	var d [tBytes]byte
	var seed [cryptoBytes]byte
	defer func() {
		clear(d[:])
		clear(seed[:])
	}()
	if _, err := io.ReadFull(rand.Reader, d[:]); err != nil {
		return nil, nil, err
	}
	if _, err := io.ReadFull(rand.Reader, seed[:]); err != nil {
		return nil, nil, err
	}
	dk := generateKeyInternal(p, d[:], seed[:])
	return dk, dk.ek, nil
}

func generateKeyInternal(p *Params, d, seed []byte) *DecapsulationKey {
	extSeed := sha3.Sum512(seed[:cryptoBytes])
	defer clear(extSeed[:])

	var s polyvec
	expandS(&s, extSeed[:cryptoBytes], p)

	var A [maxK]polyvec
	pkSeed := extSeed[cryptoBytes : cryptoBytes+pkSeedBytes]
	expandA(&A, pkSeed, p)

	var b polyvec
	dGaussian(&b, extSeed[:cryptoBytes], p)
	matrixVecMultSub(&b, &A, &s, p)

	pk := make([]byte, p.PublicKeySize)
	copy(pk[:pkSeedBytes], pkSeed)
	for i := 0; i < p.K; i++ {
		packRingQ(pk[pkSeedBytes+i*p.PKPolyBytes:], &b[i], p)
	}

	sk := make([]byte, p.SecretKeySize)
	for i := 0; i < p.K; i++ {
		packSPoly(sk[i*skPolyBytes:], &s[i])
	}
	copy(sk[p.PKESKBytes:p.PKESKBytes+tBytes], d[:tBytes])
	copy(sk[p.PKESKBytes+tBytes:], pk)

	ek := &EncapsulationKey{
		p:     p,
		pkRaw: pk,
		A:     A,
		b:     b,
		hpk:   hashH(pk),
	}
	dk := &DecapsulationKey{
		p:     p,
		skRaw: sk,
		s:     s,
		ek:    ek,
	}
	copy(dk.d[:], d[:tBytes])
	return dk
}

// GenerateKeyPair returns both DecapsulationKey and EncapsulationKey.
func GenerateKeyPair(v Variant) (*DecapsulationKey, *EncapsulationKey, error) {
	dk, _, err := GenerateKey(v)
	if err != nil {
		return nil, nil, err
	}
	return dk, dk.ek, nil
}

// NewEncapsulationKey parses and pre-expands a serialized SMAUG-T public key.
func NewEncapsulationKey(v Variant, pk []byte) (*EncapsulationKey, error) {
	p := GetParams(v)
	if p == nil {
		return nil, ErrInvalidVariant
	}
	if len(pk) != p.PublicKeySize {
		return nil, ErrInvalidPublicKey
	}
	raw := make([]byte, len(pk))
	copy(raw, pk)

	ek := &EncapsulationKey{
		p:     p,
		pkRaw: raw,
		hpk:   hashH(raw),
	}
	expandA(&ek.A, raw[:pkSeedBytes], p)
	for i := 0; i < p.K; i++ {
		unpackRingQ(&ek.b[i], raw[pkSeedBytes+i*p.PKPolyBytes:], p)
	}
	return ek, nil
}

// NewDecapsulationKey parses and pre-expands a serialized SMAUG-T secret key.
func NewDecapsulationKey(v Variant, sk []byte) (*DecapsulationKey, error) {
	p := GetParams(v)
	if p == nil {
		return nil, ErrInvalidVariant
	}
	if len(sk) != p.SecretKeySize {
		return nil, ErrInvalidSecretKey
	}
	raw := make([]byte, len(sk))
	copy(raw, sk)

	pkBytes := raw[p.PKESKBytes+tBytes:]
	ek, err := NewEncapsulationKey(v, pkBytes)
	if err != nil {
		return nil, ErrInvalidSecretKey
	}
	dk := &DecapsulationKey{
		p:     p,
		skRaw: raw,
		ek:    ek,
	}
	for i := 0; i < p.K; i++ {
		unpackSPoly(&dk.s[i], raw[i*skPolyBytes:])
	}
	copy(dk.d[:], raw[p.PKESKBytes:p.PKESKBytes+tBytes])
	return dk, nil
}

// Bytes returns a copy of the serialized public key.
func (ek *EncapsulationKey) Bytes() []byte {
	out := make([]byte, len(ek.pkRaw))
	copy(out, ek.pkRaw)
	return out
}

// Params returns the parameter metadata for this encapsulation key.
func (ek *EncapsulationKey) Params() *Params { return ek.p }

// EncapsulationKey returns the public key embedded in dk.
func (dk *DecapsulationKey) EncapsulationKey() *EncapsulationKey { return dk.ek }

// Bytes returns a copy of the serialized secret key.
func (dk *DecapsulationKey) Bytes() []byte {
	out := make([]byte, len(dk.skRaw))
	copy(out, dk.skRaw)
	return out
}

// Params returns the parameter metadata for this decapsulation key.
func (dk *DecapsulationKey) Params() *Params { return dk.p }

func (ek *EncapsulationKey) indcpaEnc(ct []byte, mu, seed []byte) {
	p := ek.p
	var r polyvec
	expandR(&r, seed, p)
	defer clear(r[:])

	var c1 polyvec
	matrixVecMultAdd(&c1, &ek.A, &r, p)
	for i := 0; i < p.K; i++ {
		for j := 0; j < polyN; j++ {
			v := (uint16(c1[i][j]) + p.RdAdd) & p.RdAnd
			c1[i][j] = int16(v >> p.Mod16LogP)
		}
		packRingP(ct[i*p.CTPoly1Bytes:], &c1[i], p)
	}

	var c2 poly
	for i := 0; i < msgBytes; i++ {
		for j := 0; j < 8; j++ {
			c2[8*i+j] = int16(uint16(mu[i]>>j) << modulus16LogT)
		}
	}
	vecVecMultAdd(&c2, &ek.b, &r, p.K, p.Mod16LogQ)
	for j := 0; j < polyN; j++ {
		v := (uint16(c2[j]) + p.RdAdd2) & p.RdAnd2
		c2[j] = int16(v >> p.Mod16LogPPrime)
	}
	packRingPPrime(ct[p.CTPolyVecBytes:], &c2, p)
}

func (dk *DecapsulationKey) indcpaDec(mu []byte, ct []byte) {
	p := dk.p
	var c1 polyvec
	var delta poly
	for i := 0; i < p.K; i++ {
		unpackRingP(&c1[i], ct[i*p.CTPoly1Bytes:], p)
		for j := 0; j < polyN; j++ {
			c1[i][j] <<= p.Mod16LogP
		}
	}
	unpackRingPPrime(&delta, ct[p.CTPolyVecBytes:], p)
	for j := 0; j < polyN; j++ {
		delta[j] <<= p.Mod16LogPPrime
	}

	vecVecMultAdd(&delta, &c1, &dk.s, p.K, p.Mod16LogP)

	for i := 0; i < polyN; i++ {
		delta[i] += decAdd
		delta[i] >>= modulus16LogT
		delta[i] &= 1
	}
	clear(mu[:msgBytes])
	for i := 0; i < msgBytes; i++ {
		var b byte
		for j := 0; j < 8; j++ {
			b ^= byte(delta[8*i+j]) << j
		}
		mu[i] = b
	}
}

// Encapsulate generates a 32-byte shared secret and ciphertext using crypto/rand.
func (ek *EncapsulationKey) Encapsulate() (sharedKey, ciphertext []byte) {
	var mu [msgBytes]byte
	defer clear(mu[:])
	if _, err := io.ReadFull(rand.Reader, mu[:]); err != nil {
		panic("smaugt: crypto/rand failed: " + err.Error())
	}
	return ek.encapsulateInternal(mu[:])
}

func (ek *EncapsulationKey) encapsulateInternal(mu []byte) (sharedKey, ciphertext []byte) {
	var seedR [deltaBytes + cryptoBytes]byte
	defer clear(seedR[:])

	hashG(seedR[:], mu[:msgBytes], ek.hpk[:])

	ct := make([]byte, ek.p.CiphertextSize)
	ek.indcpaEnc(ct, mu, seedR[:deltaBytes])

	ss := make([]byte, cryptoBytes)
	copy(ss, seedR[deltaBytes:])
	return ss, ct
}

// Decapsulate recovers the 32-byte shared secret from ciphertext.
// Per SMAUG-T FO implicit rejection, invalid ciphertexts deterministically yield
// a pseudorandom shared secret derived from secret value d and H(ct).
func (dk *DecapsulationKey) Decapsulate(ciphertext []byte) ([]byte, error) {
	p := dk.p
	if len(ciphertext) != p.CiphertextSize {
		return nil, ErrInvalidCiphertext
	}

	var mu [msgBytes]byte
	var buf [deltaBytes + cryptoBytes]byte
	var bufTmp [deltaBytes + cryptoBytes]byte
	var ctTmp [maxCTBytes]byte
	defer func() {
		clear(mu[:])
		clear(buf[:])
		clear(bufTmp[:])
		clear(ctTmp[:])
	}()

	dk.indcpaDec(mu[:], ciphertext)
	hashG(buf[:], mu[:], dk.ek.hpk[:])

	dk.ek.indcpaEnc(ctTmp[:p.CiphertextSize], mu[:], buf[:deltaBytes])

	// Constant-time implicit rejection (subtle.ConstantTimeCompare returns 1 if equal, 0 if mismatch).
	eq := subtle.ConstantTimeCompare(ciphertext, ctTmp[:p.CiphertextSize])
	fail := 1 - eq // 0 on match, 1 on mismatch

	hct := hashH(ciphertext)
	hashG(bufTmp[:], dk.d[:], hct[:])

	ss := make([]byte, cryptoBytes)
	subtle.ConstantTimeCopy(fail, buf[deltaBytes:], bufTmp[deltaBytes:])
	copy(ss, buf[deltaBytes:])
	return ss, nil
}
