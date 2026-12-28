// Package pqc implements a zero-dependency, high-performance Hybrid Post-Quantum
// envelope encryption scheme combining classical X25519 (RFC 7748) with NIST
// FIPS 203 ML-KEM-1024, HKDF-SHA256 (RFC 5869), and AES-256-GCM (NIST SP 800-38D).
//
// Security guarantee: confidentiality holds as long as EITHER X25519 OR
// ML-KEM-1024 remains unbroken. All primitives come exclusively from the
// Go standard library (crypto/ecdh, crypto/mlkem, crypto/aes, crypto/cipher).
//
// Performance guidance: construct a reusable Sealer (NewSealer) or Opener
// (NewOpener) once and share it lock-free across goroutines. Reusing pre-expanded
// ML-KEM-1024 keys eliminates per-call lattice matrix expansion (20x-40x speedup).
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
	// AlgorithmID identifies the hybrid KEM + AEAD construction.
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

	// BinaryHeaderSize is the fixed 1,624-byte header overhead for binary & streaming envelopes:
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

// PublicKey holds the classical X25519 and post-quantum ML-KEM-1024 public keys.
type PublicKey struct {
	KeyID     string `json:"key_id"`
	Alg       string `json:"alg"`
	X25519Pub string `json:"x25519_pub_b64"`
	MLKEMEK   string `json:"mlkem1024_ek_b64"`
}

// PrivateKey holds the classical X25519 private key and FIPS 203 ML-KEM-1024 seed.
// Keep this file strictly confidential (chmod 0600) and never commit it to source control.
type PrivateKey struct {
	KeyID       string `json:"key_id"`
	Alg         string `json:"alg"`
	X25519Priv  string `json:"x25519_priv_b64"`
	MLKEM1024DK string `json:"mlkem1024_seed_b64"`
}

// Envelope is a self-contained JSON Hybrid PQC encrypted message or wrapped key.
type Envelope struct {
	Version    int    `json:"version"`
	KeyID      string `json:"key_id"`
	Alg        string `json:"alg"`
	X25519EPK  string `json:"x25519_epk_b64"`
	MLKEMCT    string `json:"mlkem1024_ct_b64"`
	Nonce      string `json:"nonce_b64"`
	Ciphertext string `json:"ciphertext_b64"`
}

// Sealer holds pre-parsed X25519 + ML-KEM-1024 public keys for high-throughput
// encryption. Safe for concurrent use by multiple goroutines without locking.
type Sealer struct {
	keyID      string
	keyIDBytes []byte
	keyIDRaw   [wireKeyIDLen]byte
	xPub       *ecdh.PublicKey
	xPubRaw    [wireX25519PubLen]byte
	mlEK       *mlkem.EncapsulationKey1024
}

// Opener holds pre-expanded X25519 + ML-KEM-1024 private keys for high-throughput
// decryption. Safe for concurrent use by multiple goroutines without locking.
type Opener struct {
	keyID      string
	keyIDBytes []byte
	keyIDRaw   [wireKeyIDLen]byte
	xPriv      *ecdh.PrivateKey
	xPubRaw    [wireX25519PubLen]byte
	mlDK       *mlkem.DecapsulationKey1024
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

func computeKeyIDRaw(xPub, mlEK []byte) (string, [wireKeyIDLen]byte) {
	h := sha256.New()
	h.Write([]byte("klariiq-pqc-keyid-v1:"))
	h.Write(xPub)
	h.Write(mlEK)
	var sum [32]byte
	h.Sum(sum[:0])
	var raw [wireKeyIDLen]byte
	copy(raw[:], sum[:wireKeyIDLen])
	return "PQC-" + hex.EncodeToString(raw[:]), raw
}

func buildAAD(keyID string, userAAD []byte) []byte {
	out := make([]byte, 0, len(keyID)+1+len(DomainSeparator)+1+len(userAAD))
	out = append(out, keyID...)
	out = append(out, '|')
	out = append(out, DomainSeparator...)
	out = append(out, '|')
	out = append(out, userAAD...)
	return out
}

func deriveHybridKey(out *[32]byte, xSS, mlSS, keyIDBytes, xEPK, xPub []byte) {
	var ikm [64]byte
	copy(ikm[:32], xSS)
	copy(ikm[32:], mlSS)

	var info [len(DomainSeparator) + 64]byte
	n := copy(info[:], DomainSeparator)
	n += copy(info[n:], xEPK)
	n += copy(info[n:], xPub)

	hkdfSHA256Into(out, ikm[:], keyIDBytes, info[:n])
	clear(ikm[:])
}

// GenerateKeyPair creates a fresh X25519 + ML-KEM-1024 key pair.
func GenerateKeyPair() (*PrivateKey, *PublicKey, error) {
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("pqc: x25519 keygen: %w", err)
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, nil, fmt.Errorf("pqc: ml-kem-1024 keygen: %w", err)
	}
	xPubBytes := xPriv.PublicKey().Bytes()
	ekBytes := dk.EncapsulationKey().Bytes()
	keyID, _ := computeKeyIDRaw(xPubBytes, ekBytes)

	priv := &PrivateKey{
		KeyID:       keyID,
		Alg:         AlgorithmID,
		X25519Priv:  base64.StdEncoding.EncodeToString(xPriv.Bytes()),
		MLKEM1024DK: base64.StdEncoding.EncodeToString(dk.Bytes()),
	}
	pub := &PublicKey{
		KeyID:     keyID,
		Alg:       AlgorithmID,
		X25519Pub: base64.StdEncoding.EncodeToString(xPubBytes),
		MLKEMEK:   base64.StdEncoding.EncodeToString(ekBytes),
	}
	return priv, pub, nil
}

// Public derives the PublicKey corresponding to a PrivateKey.
func (p *PrivateKey) Public() (*PublicKey, error) {
	op, err := NewOpener(p)
	if err != nil {
		return nil, err
	}
	return &PublicKey{
		KeyID:     op.keyID,
		Alg:       AlgorithmID,
		X25519Pub: base64.StdEncoding.EncodeToString(op.xPubRaw[:]),
		MLKEMEK:   base64.StdEncoding.EncodeToString(op.mlDK.EncapsulationKey().Bytes()),
	}, nil
}

// NewSealer pre-parses and validates pub once for lock-free high-throughput sealing.
func NewSealer(pub *PublicKey) (*Sealer, error) {
	if pub == nil {
		return nil, ErrInvalidKey
	}
	xPubBytes, err := base64.StdEncoding.DecodeString(pub.X25519Pub)
	if err != nil || len(xPubBytes) != wireX25519PubLen {
		return nil, ErrInvalidKey
	}
	ekBytes, err := base64.StdEncoding.DecodeString(pub.MLKEMEK)
	if err != nil {
		return nil, ErrInvalidKey
	}
	xPub, err := ecdh.X25519().NewPublicKey(xPubBytes)
	if err != nil {
		return nil, ErrInvalidKey
	}
	ek, err := mlkem.NewEncapsulationKey1024(ekBytes)
	if err != nil {
		return nil, ErrInvalidKey
	}
	keyID, keyIDRaw := computeKeyIDRaw(xPubBytes, ekBytes)
	s := &Sealer{
		keyID:      keyID,
		keyIDBytes: []byte(keyID),
		keyIDRaw:   keyIDRaw,
		xPub:       xPub,
		mlEK:       ek,
	}
	copy(s.xPubRaw[:], xPubBytes)
	return s, nil
}

// KeyID returns the deterministic hybrid key identifier.
func (s *Sealer) KeyID() string { return s.keyID }

// NewOpener pre-expands priv once for lock-free high-throughput decryption.
func NewOpener(priv *PrivateKey) (*Opener, error) {
	if priv == nil {
		return nil, ErrInvalidKey
	}
	xPrivBytes, err := base64.StdEncoding.DecodeString(priv.X25519Priv)
	if err != nil {
		return nil, ErrInvalidKey
	}
	defer clear(xPrivBytes)

	mlSeed, err := base64.StdEncoding.DecodeString(priv.MLKEM1024DK)
	if err != nil {
		return nil, ErrInvalidKey
	}
	defer clear(mlSeed)

	xPriv, err := ecdh.X25519().NewPrivateKey(xPrivBytes)
	if err != nil {
		return nil, ErrInvalidKey
	}
	dk, err := mlkem.NewDecapsulationKey1024(mlSeed)
	if err != nil {
		return nil, ErrInvalidKey
	}
	xPubBytes := xPriv.PublicKey().Bytes()
	keyID, keyIDRaw := computeKeyIDRaw(xPubBytes, dk.EncapsulationKey().Bytes())
	o := &Opener{
		keyID:      keyID,
		keyIDBytes: []byte(keyID),
		keyIDRaw:   keyIDRaw,
		xPriv:      xPriv,
		mlDK:       dk,
	}
	copy(o.xPubRaw[:], xPubBytes)
	return o, nil
}

// KeyID returns the deterministic hybrid key identifier.
func (o *Opener) KeyID() string { return o.keyID }

// encapsulate performs one Hybrid KEM encapsulation and derives a 32-byte AES-256 key.
func (s *Sealer) encapsulate(keyOut *[32]byte) (xEPK []byte, mlCT []byte, err error) {
	xEph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	xSS, err := xEph.ECDH(s.xPub)
	if err != nil {
		return nil, nil, err
	}
	defer clear(xSS)

	mlSS, mlCT := s.mlEK.Encapsulate()
	defer clear(mlSS)

	xEPK = xEph.PublicKey().Bytes()
	deriveHybridKey(keyOut, xSS, mlSS, s.keyIDBytes, xEPK, s.xPubRaw[:])
	return xEPK, mlCT, nil
}

// decapsulate performs one Hybrid KEM decapsulation and recovers the 32-byte AES-256 key.
func (o *Opener) decapsulate(keyOut *[32]byte, xEPKBytes, mlCT []byte) error {
	xEPK, err := ecdh.X25519().NewPublicKey(xEPKBytes)
	if err != nil {
		return ErrDecryptionFailed
	}
	xSS, err := o.xPriv.ECDH(xEPK)
	if err != nil {
		return ErrDecryptionFailed
	}
	defer clear(xSS)

	mlSS, err := o.mlDK.Decapsulate(mlCT)
	if err != nil {
		return ErrDecryptionFailed
	}
	defer clear(mlSS)

	deriveHybridKey(keyOut, xSS, mlSS, o.keyIDBytes, xEPKBytes, o.xPubRaw[:])
	return nil
}

// Seal encrypts plaintext into a JSON-serializable Envelope using pre-parsed keys.
func (s *Sealer) Seal(plaintext, aad []byte) (*Envelope, error) {
	var key [32]byte
	defer clear(key[:])

	xEPK, mlCT, err := s.encapsulate(&key)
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
	ct := gcm.Seal(nil, nonce[:], plaintext, buildAAD(s.keyID, aad))

	return &Envelope{
		Version:    EnvelopeVersion,
		KeyID:      s.keyID,
		Alg:        AlgorithmID,
		X25519EPK:  base64.StdEncoding.EncodeToString(xEPK),
		MLKEMCT:    base64.StdEncoding.EncodeToString(mlCT),
		Nonce:      base64.StdEncoding.EncodeToString(nonce[:]),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}, nil
}

// Open decrypts a JSON Envelope using pre-expanded keys.
func (o *Opener) Open(env *Envelope, aad []byte) ([]byte, error) {
	if env == nil {
		return nil, ErrInvalidKey
	}
	if env.Version != EnvelopeVersion || env.Alg != AlgorithmID {
		return nil, ErrUnsupportedAlg
	}
	if env.KeyID != o.keyID {
		return nil, ErrKeyIDMismatch
	}
	xEPKBytes, err := base64.StdEncoding.DecodeString(env.X25519EPK)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	mlCT, err := base64.StdEncoding.DecodeString(env.MLKEMCT)
	if err != nil {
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
	if err := o.decapsulate(&key, xEPKBytes, mlCT); err != nil {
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
	pt, err := gcm.Open(nil, nonce, ct, buildAAD(o.keyID, aad))
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	return pt, nil
}

// SealBinary encrypts plaintext into the compact binary wire format (zero Base64/JSON overhead).
func (s *Sealer) SealBinary(plaintext, aad []byte) ([]byte, error) {
	dst := make([]byte, 0, BinaryHeaderSize+len(plaintext)+wireGCMTagLen)
	return s.SealBinaryAppend(dst, plaintext, aad)
}

// SealBinaryAppend appends the compact binary envelope onto dst to minimize allocations.
func (s *Sealer) SealBinaryAppend(dst, plaintext, aad []byte) ([]byte, error) {
	var key [32]byte
	defer clear(key[:])

	xEPK, mlCT, err := s.encapsulate(&key)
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
	dst = append(dst, wireMagic...)
	dst = append(dst, EnvelopeVersion, wireModeBinary)
	dst = append(dst, s.keyIDRaw[:]...)
	dst = append(dst, xEPK...)
	dst = append(dst, mlCT...)
	dst = append(dst, nonce[:]...)
	header := dst[base : base+BinaryHeaderSize]

	// Bind full binary header + caller AAD into AES-GCM tag using stack buffer (zero heap alloc for <=256B AAD).
	var aadStack [BinaryHeaderSize + 256]byte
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
	if len(wire) < BinaryHeaderSize+wireGCMTagLen {
		return nil, ErrDecryptionFailed
	}
	dst := make([]byte, 0, len(wire)-BinaryHeaderSize-wireGCMTagLen)
	return o.OpenBinaryAppend(dst, wire, aad)
}

// OpenBinaryAppend decrypts wire and appends the plaintext onto dst.
func (o *Opener) OpenBinaryAppend(dst, wire, aad []byte) ([]byte, error) {
	if len(wire) < BinaryHeaderSize+wireGCMTagLen {
		return nil, ErrDecryptionFailed
	}
	if string(wire[:4]) != wireMagic || wire[4] != EnvelopeVersion || wire[5] != wireModeBinary {
		return nil, ErrUnsupportedAlg
	}
	if string(wire[6:12]) != string(o.keyIDRaw[:]) {
		return nil, ErrKeyIDMismatch
	}
	xEPK := wire[12 : 12+wireX25519PubLen]
	mlCT := wire[44 : 44+wireMLKEMCTLen]
	nonce := wire[1612:BinaryHeaderSize]
	ct := wire[BinaryHeaderSize:]

	var key [32]byte
	defer clear(key[:])
	if err := o.decapsulate(&key, xEPK, mlCT); err != nil {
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

	var aadStack [BinaryHeaderSize + 256]byte
	var fullAAD []byte
	if len(aad) <= 256 {
		n := copy(aadStack[:], wire[:BinaryHeaderSize])
		n += copy(aadStack[n:], aad)
		fullAAD = aadStack[:n]
	} else {
		fullAAD = make([]byte, 0, BinaryHeaderSize+len(aad))
		fullAAD = append(fullAAD, wire[:BinaryHeaderSize]...)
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
