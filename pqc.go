// Package pqc implements a zero-dependency, high-performance Hybrid Post-Quantum
// envelope encryption scheme combining classical X25519 (RFC 7748) with NIST
// FIPS 203 ML-KEM-1024 (default) or Korean KpqC standardized KEMs (SMAUG-T1/3/5,
// NTRU+768/864/1152), HKDF-SHA256 (RFC 5869), and AES-256-GCM (NIST SP 800-38D).
//
// Security guarantee: confidentiality holds as long as EITHER X25519 OR the
// selected post-quantum KEM remains unbroken. All cryptographic primitives rely
// exclusively on the Go standard library (zero external module dependencies).
//
// Performance guidance: construct a reusable Sealer (NewSealer) or Opener
// (NewOpener) once and share it lock-free across goroutines. Reusing pre-expanded
// lattice keys eliminates per-call matrix/NTT expansion (20x-40x speedup).
package pqc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	// EnvelopeVersion is the wire format version for serialized hybrid PQC envelopes.
	EnvelopeVersion = 1
	// AlgorithmID identifies the default NIST FIPS 203 hybrid KEM + AEAD construction.
	AlgorithmID = "X25519+ML-KEM-1024+HKDF-SHA256+AES-256-GCM"
	// DomainSeparator binds derived keys strictly to this protocol.
	DomainSeparator = "klariiq-hybrid-pqc-envelope-v1"

	// Binary wire format constants
	wireMagic        = "KPQC"
	wireModeBinary   = 0x01
	wireModeStream   = 0x02
	wireModeSession  = 0x03
	wireKeyIDLen     = 6
	wireX25519PubLen = 32
	wireMLKEMCTLen   = mlkem.CiphertextSize1024 // 1568 bytes
	wireNonceLen     = 12
	wireGCMTagLen    = 16

	// BinaryHeaderSize is the fixed 1,624-byte v1 header overhead for ML-KEM-1024
	// binary & streaming envelopes:
	// magic(4) + version(1) + mode(1) + keyID(6) + x25519EPK(32) + mlkemCT(1568) + nonce(12).
	BinaryHeaderSize = 4 + 1 + 1 + wireKeyIDLen + wireX25519PubLen + wireMLKEMCTLen + wireNonceLen
)

var (
	ErrInvalidKey       = errors.New("pqc: invalid key material")
	ErrKeyIDMismatch    = errors.New("pqc: envelope key_id does not match private key")
	ErrUnsupportedAlg   = errors.New("pqc: unsupported envelope version or algorithm")
	ErrDecryptionFailed = errors.New("pqc: authentication or decryption failed")
	ErrTruncatedStream  = errors.New("pqc: stream truncated before final chunk")
	ErrSessionExhausted = errors.New("pqc: session rekey limit reached or session closed")
)

// PublicKey holds the classical X25519 and post-quantum KEM public keys.
type PublicKey struct {
	KeyID     string `json:"key_id"`
	Alg       string `json:"alg"`
	X25519Pub string `json:"x25519_pub_b64"`
	MLKEMEK   string `json:"mlkem1024_ek_b64,omitempty"`
	KEMEK     string `json:"kem_ek_b64,omitempty"`
}

// PrivateKey holds the classical X25519 private key and post-quantum KEM secret key.
// Keep this file strictly confidential (chmod 0600) and never commit it to source control.
type PrivateKey struct {
	KeyID       string `json:"key_id"`
	Alg         string `json:"alg"`
	X25519Priv  string `json:"x25519_priv_b64"`
	MLKEM1024DK string `json:"mlkem1024_seed_b64,omitempty"`
	KEMDK       string `json:"kem_dk_b64,omitempty"`
	KEMEK       string `json:"kem_ek_b64,omitempty"` // cached for suites whose secret key omits raw pk (e.g. NTRU+)
}

// Envelope is a self-contained JSON Hybrid PQC encrypted message or wrapped key.
type Envelope struct {
	Version    int    `json:"version"`
	KeyID      string `json:"key_id"`
	Alg        string `json:"alg"`
	X25519EPK  string `json:"x25519_epk_b64"`
	MLKEMCT    string `json:"mlkem1024_ct_b64,omitempty"`
	KEMCT      string `json:"kem_ct_b64,omitempty"`
	Nonce      string `json:"nonce_b64"`
	Ciphertext string `json:"ciphertext_b64"`
}

// Suite returns the KEMSuite identified by pub.Alg (defaults to SuiteMLKEM1024).
func (p *PublicKey) Suite() (KEMSuite, error) {
	if p == nil {
		return "", ErrInvalidKey
	}
	spec, ok := suiteFromAlg(p.Alg)
	if !ok {
		return "", ErrUnsupportedAlg
	}
	return spec.suite, nil
}

// Suite returns the KEMSuite identified by priv.Alg (defaults to SuiteMLKEM1024).
func (p *PrivateKey) Suite() (KEMSuite, error) {
	if p == nil {
		return "", ErrInvalidKey
	}
	spec, ok := suiteFromAlg(p.Alg)
	if !ok {
		return "", ErrUnsupportedAlg
	}
	return spec.suite, nil
}

// Sealer holds pre-parsed X25519 + post-quantum KEM public keys for high-throughput
// encryption. Safe for concurrent use by multiple goroutines without locking.
type Sealer struct {
	spec       suiteSpec
	keyID      string
	keyIDBytes []byte
	keyIDRaw   [wireKeyIDLen]byte
	xPub       *ecdh.PublicKey
	xPubRaw    [wireX25519PubLen]byte
	pqEK       pqEncapsulator
}

// Opener holds pre-expanded X25519 + post-quantum KEM private keys for high-throughput
// decryption. Safe for concurrent use by multiple goroutines without locking.
type Opener struct {
	spec       suiteSpec
	keyID      string
	keyIDBytes []byte
	keyIDRaw   [wireKeyIDLen]byte
	xPriv      *ecdh.PrivateKey
	xPubRaw    [wireX25519PubLen]byte
	pqDK       pqDecapsulator
}

// hmacSHA256Stack computes RFC 2104 HMAC-SHA256 strictly on the stack (zero heap allocations).
// key must be <= 64 bytes and msg <= 192 bytes (true for all internal HKDF calls).
func hmacSHA256Stack(out *[32]byte, key, msg []byte) {
	var ipad [64 + 192]byte
	var opad [64 + 32]byte
	for i := 0; i < 64; i++ {
		var kb byte
		if i < len(key) {
			kb = key[i]
		}
		ipad[i] = kb ^ 0x36
		opad[i] = kb ^ 0x5c
	}
	n := copy(ipad[64:], msg)
	inner := sha256.Sum256(ipad[:64+n])
	copy(opad[64:], inner[:])
	*out = sha256.Sum256(opad[:96])
	clear(ipad[:])
	clear(opad[:])
	clear(inner[:])
}

// hkdfSHA256Into derives a 32-byte key per RFC 5869 strictly on the stack (zero heap allocations).
func hkdfSHA256Into(out *[32]byte, ikm, salt, info []byte) {
	var prk [32]byte
	hmacSHA256Stack(&prk, salt, ikm)

	var expandMsg [192]byte
	n := copy(expandMsg[:], info)
	expandMsg[n] = 0x01
	hmacSHA256Stack(out, prk[:], expandMsg[:n+1])

	clear(prk[:])
	clear(expandMsg[:n+1])
}

func computeKeyIDRaw(suite KEMSuite, xPub, kemEK []byte) (string, [wireKeyIDLen]byte) {
	h := sha256.New()
	h.Write([]byte("klariiq-pqc-keyid-v1:"))
	if suite != SuiteMLKEM1024 {
		h.Write([]byte(suite))
		h.Write([]byte(":"))
	}
	h.Write(xPub)
	h.Write(kemEK)
	var sum [32]byte
	h.Sum(sum[:0])
	var raw [wireKeyIDLen]byte
	copy(raw[:], sum[:wireKeyIDLen])
	return "PQC-" + hex.EncodeToString(raw[:]), raw
}

func buildAAD(keyID, domain string, userAAD []byte) []byte {
	out := make([]byte, 0, len(keyID)+1+len(domain)+1+len(userAAD))
	out = append(out, keyID...)
	out = append(out, '|')
	out = append(out, domain...)
	out = append(out, '|')
	out = append(out, userAAD...)
	return out
}

func deriveHybridKey(out *[32]byte, domain string, xSS, pqSS, keyIDBytes, xEPK, xPub []byte) {
	var ikm [64]byte
	copy(ikm[:32], xSS)
	copy(ikm[32:], pqSS)

	var info [128]byte
	n := copy(info[:], domain)
	n += copy(info[n:], xEPK)
	n += copy(info[n:], xPub)

	hkdfSHA256Into(out, ikm[:], keyIDBytes, info[:n])
	clear(ikm[:])
}

// GenerateKeyPair creates a fresh X25519 + ML-KEM-1024 key pair (default NIST FIPS 203 suite).
func GenerateKeyPair() (*PrivateKey, *PublicKey, error) {
	return GenerateKeyPairWithSuite(SuiteMLKEM1024)
}

// GenerateKeyPairWithSuite creates a fresh Hybrid PQC key pair for the requested KEMSuite
// (NIST FIPS 203 ML-KEM-1024 or Korean KpqC SMAUG-T1/3/5 / NTRU+768/864/1152).
func GenerateKeyPairWithSuite(suite KEMSuite) (*PrivateKey, *PublicKey, error) {
	spec, ok := suiteRegistry[suite]
	if !ok {
		return nil, nil, ErrUnsupportedAlg
	}
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("pqc: x25519 keygen: %w", err)
	}
	ekBytes, dkBytes, err := generatePQKey(suite)
	if err != nil {
		return nil, nil, fmt.Errorf("pqc: %s keygen: %w", suite, err)
	}
	defer clear(dkBytes)

	xPubBytes := xPriv.PublicKey().Bytes()
	keyID, _ := computeKeyIDRaw(suite, xPubBytes, ekBytes)

	priv := &PrivateKey{
		KeyID:      keyID,
		Alg:        spec.algID,
		X25519Priv: base64.StdEncoding.EncodeToString(xPriv.Bytes()),
	}
	pub := &PublicKey{
		KeyID:     keyID,
		Alg:       spec.algID,
		X25519Pub: base64.StdEncoding.EncodeToString(xPubBytes),
	}
	if suite == SuiteMLKEM1024 {
		priv.MLKEM1024DK = base64.StdEncoding.EncodeToString(dkBytes)
		pub.MLKEMEK = base64.StdEncoding.EncodeToString(ekBytes)
	} else {
		priv.KEMDK = base64.StdEncoding.EncodeToString(dkBytes)
		priv.KEMEK = base64.StdEncoding.EncodeToString(ekBytes)
		pub.KEMEK = base64.StdEncoding.EncodeToString(ekBytes)
	}
	return priv, pub, nil
}

// Public derives the PublicKey corresponding to a PrivateKey.
func (p *PrivateKey) Public() (*PublicKey, error) {
	op, err := NewOpener(p)
	if err != nil {
		return nil, err
	}
	ekBytes, err := op.pqDK.PublicBytes()
	if err != nil {
		return nil, err
	}
	pub := &PublicKey{
		KeyID:     op.keyID,
		Alg:       op.spec.algID,
		X25519Pub: base64.StdEncoding.EncodeToString(op.xPubRaw[:]),
	}
	if op.spec.suite == SuiteMLKEM1024 {
		pub.MLKEMEK = base64.StdEncoding.EncodeToString(ekBytes)
	} else {
		pub.KEMEK = base64.StdEncoding.EncodeToString(ekBytes)
	}
	return pub, nil
}

// NewSealer pre-parses and validates pub once for lock-free high-throughput sealing.
func NewSealer(pub *PublicKey) (*Sealer, error) {
	if pub == nil {
		return nil, ErrInvalidKey
	}
	spec, ok := suiteFromAlg(pub.Alg)
	if !ok {
		return nil, ErrUnsupportedAlg
	}
	xPubBytes, err := base64.StdEncoding.DecodeString(pub.X25519Pub)
	if err != nil || len(xPubBytes) != wireX25519PubLen {
		return nil, ErrInvalidKey
	}
	ekB64 := pub.KEMEK
	if spec.suite == SuiteMLKEM1024 && ekB64 == "" {
		ekB64 = pub.MLKEMEK
	}
	ekBytes, err := base64.StdEncoding.DecodeString(ekB64)
	if err != nil || len(ekBytes) == 0 {
		return nil, ErrInvalidKey
	}
	xPub, err := ecdh.X25519().NewPublicKey(xPubBytes)
	if err != nil {
		return nil, ErrInvalidKey
	}
	pqEK, err := parsePQEncapsulator(spec.suite, ekBytes)
	if err != nil {
		return nil, err
	}
	keyID, keyIDRaw := computeKeyIDRaw(spec.suite, xPubBytes, ekBytes)
	s := &Sealer{
		spec:       spec,
		keyID:      keyID,
		keyIDBytes: []byte(keyID),
		keyIDRaw:   keyIDRaw,
		xPub:       xPub,
		pqEK:       pqEK,
	}
	copy(s.xPubRaw[:], xPubBytes)
	return s, nil
}

// KeyID returns the deterministic hybrid key identifier.
func (s *Sealer) KeyID() string { return s.keyID }

// Suite returns the active post-quantum KEM suite for this Sealer.
func (s *Sealer) Suite() KEMSuite { return s.spec.suite }

// HeaderSize returns the binary/stream wire header overhead in bytes for this Sealer.
func (s *Sealer) HeaderSize() int { return s.spec.suite.HeaderSize() }

// NewOpener pre-expands priv once for lock-free high-throughput decryption.
func NewOpener(priv *PrivateKey) (*Opener, error) {
	if priv == nil {
		return nil, ErrInvalidKey
	}
	spec, ok := suiteFromAlg(priv.Alg)
	if !ok {
		return nil, ErrUnsupportedAlg
	}
	xPrivBytes, err := base64.StdEncoding.DecodeString(priv.X25519Priv)
	if err != nil {
		return nil, ErrInvalidKey
	}
	defer clear(xPrivBytes)

	dkB64 := priv.KEMDK
	if spec.suite == SuiteMLKEM1024 && dkB64 == "" {
		dkB64 = priv.MLKEM1024DK
	}
	dkRaw, err := base64.StdEncoding.DecodeString(dkB64)
	if err != nil || len(dkRaw) == 0 {
		return nil, ErrInvalidKey
	}
	defer clear(dkRaw)

	var ekRaw []byte
	if priv.KEMEK != "" {
		ekRaw, err = base64.StdEncoding.DecodeString(priv.KEMEK)
		if err != nil {
			return nil, ErrInvalidKey
		}
	}

	xPriv, err := ecdh.X25519().NewPrivateKey(xPrivBytes)
	if err != nil {
		return nil, ErrInvalidKey
	}
	pqDK, err := parsePQDecapsulator(spec.suite, dkRaw, ekRaw)
	if err != nil {
		return nil, err
	}
	pubBytes, err := pqDK.PublicBytes()
	if err != nil {
		return nil, ErrInvalidKey
	}
	xPubBytes := xPriv.PublicKey().Bytes()
	keyID, keyIDRaw := computeKeyIDRaw(spec.suite, xPubBytes, pubBytes)
	o := &Opener{
		spec:       spec,
		keyID:      keyID,
		keyIDBytes: []byte(keyID),
		keyIDRaw:   keyIDRaw,
		xPriv:      xPriv,
		pqDK:       pqDK,
	}
	copy(o.xPubRaw[:], xPubBytes)
	return o, nil
}

// KeyID returns the deterministic hybrid key identifier.
func (o *Opener) KeyID() string { return o.keyID }

// Suite returns the active post-quantum KEM suite for this Opener.
func (o *Opener) Suite() KEMSuite { return o.spec.suite }

// HeaderSize returns the binary/stream wire header overhead in bytes for this Opener.
func (o *Opener) HeaderSize() int { return o.spec.suite.HeaderSize() }

// encapsulate performs one Hybrid KEM encapsulation and derives a 32-byte AES-256 key.
func (s *Sealer) encapsulate(keyOut *[32]byte) (xEPK []byte, kemCT []byte, err error) {
	xEph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	xSS, err := xEph.ECDH(s.xPub)
	if err != nil {
		return nil, nil, err
	}
	defer clear(xSS)

	pqSS, kemCT := s.pqEK.Encapsulate()
	defer clear(pqSS)

	xEPK = xEph.PublicKey().Bytes()
	deriveHybridKey(keyOut, s.spec.domain, xSS, pqSS, s.keyIDBytes, xEPK, s.xPubRaw[:])
	return xEPK, kemCT, nil
}

// decapsulate performs one Hybrid KEM decapsulation and recovers the 32-byte AES-256 key.
func (o *Opener) decapsulate(keyOut *[32]byte, xEPKBytes, kemCT []byte) error {
	xEPK, err := ecdh.X25519().NewPublicKey(xEPKBytes)
	if err != nil {
		return ErrDecryptionFailed
	}
	xSS, err := o.xPriv.ECDH(xEPK)
	if err != nil {
		return ErrDecryptionFailed
	}
	defer clear(xSS)

	pqSS, err := o.pqDK.Decapsulate(kemCT)
	if err != nil {
		return ErrDecryptionFailed
	}
	defer clear(pqSS)

	deriveHybridKey(keyOut, o.spec.domain, xSS, pqSS, o.keyIDBytes, xEPKBytes, o.xPubRaw[:])
	return nil
}

// Seal encrypts plaintext into a JSON-serializable Envelope using pre-parsed keys.
func (s *Sealer) Seal(plaintext, aad []byte) (*Envelope, error) {
	var key [32]byte
	defer clear(key[:])

	xEPK, kemCT, err := s.encapsulate(&key)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	var nonce [wireNonceLen]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce[:], plaintext, buildAAD(s.keyID, s.spec.domain, aad))

	env := &Envelope{
		Version:    EnvelopeVersion,
		KeyID:      s.keyID,
		Alg:        s.spec.algID,
		X25519EPK:  base64.StdEncoding.EncodeToString(xEPK),
		Nonce:      base64.StdEncoding.EncodeToString(nonce[:]),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}
	if s.spec.suite == SuiteMLKEM1024 {
		env.MLKEMCT = base64.StdEncoding.EncodeToString(kemCT)
	} else {
		env.KEMCT = base64.StdEncoding.EncodeToString(kemCT)
	}
	return env, nil
}

// Open decrypts a JSON Envelope using pre-expanded keys.
func (o *Opener) Open(env *Envelope, aad []byte) ([]byte, error) {
	if env == nil {
		return nil, ErrInvalidKey
	}
	if env.Version != EnvelopeVersion || env.Alg != o.spec.algID {
		return nil, ErrUnsupportedAlg
	}
	if env.KeyID != o.keyID {
		return nil, ErrKeyIDMismatch
	}
	xEPKBytes, err := base64.StdEncoding.DecodeString(env.X25519EPK)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	ctB64 := env.KEMCT
	if o.spec.suite == SuiteMLKEM1024 && ctB64 == "" {
		ctB64 = env.MLKEMCT
	}
	kemCT, err := base64.StdEncoding.DecodeString(ctB64)
	if err != nil || len(kemCT) != o.spec.ctLen {
		return nil, ErrDecryptionFailed
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil || len(nonce) != wireNonceLen {
		return nil, ErrDecryptionFailed
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, ErrDecryptionFailed
	}

	var key [32]byte
	defer clear(key[:])
	if err := o.decapsulate(&key, xEPKBytes, kemCT); err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	pt, err := gcm.Open(nil, nonce, ct, buildAAD(o.keyID, o.spec.domain, aad))
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	return pt, nil
}

// SealBinary encrypts plaintext into the compact binary wire format (zero Base64/JSON overhead).
func (s *Sealer) SealBinary(plaintext, aad []byte) ([]byte, error) {
	dst := make([]byte, 0, s.HeaderSize()+len(plaintext)+wireGCMTagLen)
	return s.SealBinaryAppend(dst, plaintext, aad)
}

// SealBinaryAppend appends the compact binary envelope onto dst to minimize allocations.
func (s *Sealer) SealBinaryAppend(dst, plaintext, aad []byte) ([]byte, error) {
	var key [32]byte
	defer clear(key[:])

	xEPK, kemCT, err := s.encapsulate(&key)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	var nonce [wireNonceLen]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, err
	}

	base := len(dst)
	dst = appendWireHeader(dst, wireModeBinary, s.spec, s.keyIDRaw, xEPK, kemCT, nonce[:])
	header := dst[base:]

	var aadStack [maxWireHeaderSize + 256]byte
	var fullAAD []byte
	if len(aad) <= 256 {
		n := copy(aadStack[:], header)
		n += copy(aadStack[n:], aad)
		fullAAD = aadStack[:n]
	} else {
		fullAAD = make([]byte, 0, len(header)+len(aad))
		fullAAD = append(fullAAD, header...)
		fullAAD = append(fullAAD, aad...)
	}

	dst = gcm.Seal(dst, nonce[:], plaintext, fullAAD)
	return dst, nil
}

// OpenBinary decrypts a compact binary envelope created by SealBinary.
func (o *Opener) OpenBinary(wire, aad []byte) ([]byte, error) {
	hdrLen := o.HeaderSize()
	if len(wire) < hdrLen+wireGCMTagLen {
		return nil, ErrDecryptionFailed
	}
	dst := make([]byte, 0, len(wire)-hdrLen-wireGCMTagLen)
	return o.OpenBinaryAppend(dst, wire, aad)
}

// OpenBinaryAppend decrypts wire and appends the plaintext onto dst.
func (o *Opener) OpenBinaryAppend(dst, wire, aad []byte) ([]byte, error) {
	hdrLen, xEPK, kemCT, nonce, err := parseWireHeader(wire, wireModeBinary, o.spec, o.keyIDRaw)
	if err != nil {
		return nil, err
	}
	if len(wire) < hdrLen+wireGCMTagLen {
		return nil, ErrDecryptionFailed
	}
	ct := wire[hdrLen:]

	var key [32]byte
	defer clear(key[:])
	if err := o.decapsulate(&key, xEPK, kemCT); err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}

	var aadStack [maxWireHeaderSize + 256]byte
	var fullAAD []byte
	if len(aad) <= 256 {
		n := copy(aadStack[:], wire[:hdrLen])
		n += copy(aadStack[n:], aad)
		fullAAD = aadStack[:n]
	} else {
		fullAAD = make([]byte, 0, hdrLen+len(aad))
		fullAAD = append(fullAAD, wire[:hdrLen]...)
		fullAAD = append(fullAAD, aad...)
	}

	pt, err := gcm.Open(dst, nonce, ct, fullAAD)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	return pt, nil
}

// Seal is a convenience wrapper for single-shot JSON encryption.
// For repeated operations, prefer NewSealer(pub).Seal(...) for 20x-40x higher throughput.
func Seal(pub *PublicKey, plaintext, aad []byte) (*Envelope, error) {
	s, err := NewSealer(pub)
	if err != nil {
		return nil, err
	}
	return s.Seal(plaintext, aad)
}

// Open is a convenience wrapper for single-shot JSON decryption.
// For repeated operations, prefer NewOpener(priv).Open(...) for 20x-40x higher throughput.
func Open(priv *PrivateKey, env *Envelope, aad []byte) ([]byte, error) {
	o, err := NewOpener(priv)
	if err != nil {
		return nil, err
	}
	return o.Open(env, aad)
}

// MarshalJSONIndent serializes any key or envelope as formatted JSON.
func MarshalJSONIndent(v any) ([]byte, error) {
	return json.MarshalIndent(v, "", "  ")
}
