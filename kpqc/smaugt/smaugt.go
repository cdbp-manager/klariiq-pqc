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

// EncapsulationKey holds a pre-expanded SMAUG-T public key in exact NTT domain
// (pre-transposed matrix A^T, vector b, and H(pk)).
// Safe for concurrent use across goroutines without locking.
type EncapsulationKey struct {
	p      *Params
	pkRaw  []byte
	aTNTT  [maxK][maxK]nttPoly // aTNTT[i][j] = NTT(A[j][i] >> Mod16LogQ)
	bNTT   [maxK]nttPoly       // bNTT[i] = NTT(b[i] >> Mod16LogQ)
	hpk    [32]byte
}

// DecapsulationKey holds a pre-expanded SMAUG-T secret key in exact NTT domain
// and its embedded public key. Safe for concurrent use across goroutines.
type DecapsulationKey struct {
	p     *Params
	skRaw []byte
	sNTT  [maxK]nttPoly
	d     [tBytes]byte
	ek    *EncapsulationKey
}

// GenerateKeyFromSeed deterministically generates a SMAUG-T key pair from 32-byte d and 32-byte seed.
func GenerateKeyFromSeed(v Variant, d, seed []byte) (*DecapsulationKey, *EncapsulationKey, error) {
	p := GetParams(v)
	if p == nil {
		return nil, nil, ErrInvalidVariant
	}
	if len(d) < tBytes || len(seed) < cryptoBytes {
		return nil, nil, ErrInvalidSecretKey
	}
	dk := generateKeyInternal(p, d[:tBytes], seed[:cryptoBytes])
	return dk, dk.ek, nil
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
	defer clear(s[:])

	var sNTT [maxK]nttPoly
	for i := 0; i < p.K; i++ {
		polyToNTT(&sNTT[i], &s[i])
	}

	var A [maxK]polyvec
	pkSeed := extSeed[cryptoBytes : cryptoBytes+pkSeedBytes]
	expandA(&A, pkSeed, p)

	var aRowNTT [maxK]nttPoly
	var aTNTT [maxK][maxK]nttPoly
	var b polyvec
	dGaussian(&b, extSeed[:cryptoBytes], p)

	for i := 0; i < p.K; i++ {
		for j := 0; j < p.K; j++ {
			polyShiftToNTT(&aRowNTT[j], &A[i][j], p.Mod16LogQ)
			aTNTT[j][i] = aRowNTT[j]
		}
		nttInnerProdSub(&b[i], &aRowNTT, &sNTT, p.K, p.Mod16LogQ)
	}

	pk := make([]byte, p.PublicKeySize)
	copy(pk[:pkSeedBytes], pkSeed)
	var bNTT [maxK]nttPoly
	for i := 0; i < p.K; i++ {
		packRingQ(pk[pkSeedBytes+i*p.PKPolyBytes:], &b[i], p)
		// Match unpacked precision (low Mod16LogQ bits masked to 0 by packRingQ/unpackRingQ)
		polyShiftToNTT(&bNTT[i], &b[i], p.Mod16LogQ)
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
		aTNTT: aTNTT,
		bNTT:  bNTT,
		hpk:   hashH(pk),
	}
	dk := &DecapsulationKey{
		p:     p,
		skRaw: sk,
		sNTT:  sNTT,
		ek:    ek,
	}
	copy(dk.d[:], d[:tBytes])
	return dk
}

// GenerateKeyPair returns both DecapsulationKey and EncapsulationKey.
func GenerateKeyPair(v Variant) (*DecapsulationKey, *EncapsulationKey, error) {
	return GenerateKey(v)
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
	var A [maxK]polyvec
	expandA(&A, raw[:pkSeedBytes], p)
	for i := 0; i < p.K; i++ {
		for j := 0; j < p.K; j++ {
			polyShiftToNTT(&ek.aTNTT[j][i], &A[i][j], p.Mod16LogQ)
		}
	}
	var bi poly
	for i := 0; i < p.K; i++ {
		unpackRingQ(&bi, raw[pkSeedBytes+i*p.PKPolyBytes:], p)
		polyShiftToNTT(&ek.bNTT[i], &bi, p.Mod16LogQ)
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
		clear(raw)
		return nil, ErrInvalidSecretKey
	}
	dk := &DecapsulationKey{
		p:     p,
		skRaw: raw,
		ek:    ek,
	}
	var si poly
	defer clear(si[:])
	for i := 0; i < p.K; i++ {
		unpackSPoly(&si, raw[i*skPolyBytes:])
		polyToNTT(&dk.sNTT[i], &si)
	}
	copy(dk.d[:], raw[p.PKESKBytes:p.PKESKBytes+tBytes])
	return dk, nil
}

// Close wipes sensitive secret key material from memory.
func (dk *DecapsulationKey) Close() {
	clear(dk.skRaw)
	clear(dk.sNTT[:])
	clear(dk.d[:])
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

	var rNTT [maxK]nttPoly
	defer clear(rNTT[:])
	for i := 0; i < p.K; i++ {
		polyToNTT(&rNTT[i], &r[i])
	}

	var c1i poly
	for i := 0; i < p.K; i++ {
		nttInnerProdSet(&c1i, &ek.aTNTT[i], &rNTT, p.K, p.Mod16LogQ)
		for j := 0; j < polyN; j++ {
			v := (uint16(c1i[j]) + p.RdAdd) & p.RdAnd
			c1i[j] = int16(v >> p.Mod16LogP)
		}
		packRingP(ct[i*p.CTPoly1Bytes:], &c1i, p)
	}

	var c2 poly
	for i := 0; i < msgBytes; i++ {
		m := mu[i]
		c2[8*i+0] = int16(uint16(m>>0) << modulus16LogT)
		c2[8*i+1] = int16(uint16(m>>1) << modulus16LogT)
		c2[8*i+2] = int16(uint16(m>>2) << modulus16LogT)
		c2[8*i+3] = int16(uint16(m>>3) << modulus16LogT)
		c2[8*i+4] = int16(uint16(m>>4) << modulus16LogT)
		c2[8*i+5] = int16(uint16(m>>5) << modulus16LogT)
		c2[8*i+6] = int16(uint16(m>>6) << modulus16LogT)
		c2[8*i+7] = int16(uint16(m>>7) << modulus16LogT)
	}
	nttInnerProdAdd(&c2, &ek.bNTT, &rNTT, p.K, p.Mod16LogQ)
	for j := 0; j < polyN; j++ {
		v := (uint16(c2[j]) + p.RdAdd2) & p.RdAnd2
		c2[j] = int16(v >> p.Mod16LogPPrime)
	}
	packRingPPrime(ct[p.CTPolyVecBytes:], &c2, p)
}

func (dk *DecapsulationKey) indcpaDec(mu []byte, ct []byte) {
	p := dk.p
	var c1NTT [maxK]nttPoly
	var c1i poly
	for i := 0; i < p.K; i++ {
		unpackRingP(&c1i, ct[i*p.CTPoly1Bytes:], p)
		// c1i is in [0, 2^LogP - 1]; original code did (c1i << Mod16LogP) >> Mod16LogP
		// which sign-extends bit (LogP-1) into int16.
		for j := 0; j < polyN; j++ {
			c1NTT[i][j] = int32((c1i[j] << p.Mod16LogP) >> p.Mod16LogP)
		}
		nttForward(&c1NTT[i])
	}

	var delta poly
	unpackRingPPrime(&delta, ct[p.CTPolyVecBytes:], p)
	for j := 0; j < polyN; j++ {
		delta[j] <<= p.Mod16LogPPrime
	}

	nttInnerProdAdd(&delta, &c1NTT, &dk.sNTT, p.K, p.Mod16LogP)

	for i := 0; i < msgBytes; i++ {
		var b byte
		for j := 0; j < 8; j++ {
			bit := (delta[8*i+j] + decAdd) >> modulus16LogT & 1
			b |= byte(bit) << j
		}
		mu[i] = b
	}
}

// EncapsulateTo writes the 32-byte shared secret into ssDst and ciphertext into ctDst
// with zero heap allocations.
func (ek *EncapsulationKey) EncapsulateTo(ssDst, ctDst []byte) error {
	if len(ssDst) < cryptoBytes || len(ctDst) < ek.p.CiphertextSize {
		return ErrInvalidCiphertext
	}
	var mu [msgBytes]byte
	defer clear(mu[:])
	if _, err := io.ReadFull(rand.Reader, mu[:]); err != nil {
		return err
	}
	ek.encapsulateInternalInto(ssDst[:cryptoBytes], ctDst[:ek.p.CiphertextSize], mu[:])
	return nil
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
	ct := make([]byte, ek.p.CiphertextSize)
	ss := make([]byte, cryptoBytes)
	ek.encapsulateInternalInto(ss, ct, mu)
	return ss, ct
}

func (ek *EncapsulationKey) encapsulateInternalInto(ss, ct, mu []byte) {
	var seedR [deltaBytes + cryptoBytes]byte
	defer clear(seedR[:])

	hashG(seedR[:], mu[:msgBytes], ek.hpk[:])
	ek.indcpaEnc(ct, mu, seedR[:deltaBytes])
	copy(ss[:cryptoBytes], seedR[deltaBytes:])
}

// DecapsulateTo recovers the 32-byte shared secret into ssDst with zero heap allocations.
func (dk *DecapsulationKey) DecapsulateTo(ssDst, ciphertext []byte) error {
	p := dk.p
	if len(ciphertext) != p.CiphertextSize || len(ssDst) < cryptoBytes {
		return ErrInvalidCiphertext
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

	eq := subtle.ConstantTimeCompare(ciphertext, ctTmp[:p.CiphertextSize])
	fail := 1 - eq

	hct := hashH(ciphertext)
	hashG(bufTmp[:], dk.d[:], hct[:])

	subtle.ConstantTimeCopy(fail, buf[deltaBytes:], bufTmp[deltaBytes:])
	copy(ssDst[:cryptoBytes], buf[deltaBytes:])
	return nil
}

// Decapsulate recovers the 32-byte shared secret from ciphertext.
func (dk *DecapsulationKey) Decapsulate(ciphertext []byte) ([]byte, error) {
	ss := make([]byte, cryptoBytes)
	if err := dk.DecapsulateTo(ss, ciphertext); err != nil {
		return nil, err
	}
	return ss, nil
}
