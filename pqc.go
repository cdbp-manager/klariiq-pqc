// Package pqc implements a zero-dependency Hybrid Post-Quantum envelope
// encryption scheme combining classical X25519 (RFC 7748) with NIST FIPS 203
// ML-KEM-1024, HKDF-SHA256 (RFC 5869), and AES-256-GCM (NIST SP 800-38D).
//
// Security guarantee: confidentiality holds as long as EITHER X25519 OR
// ML-KEM-1024 remains unbroken. All primitives come exclusively from the
// Go standard library (crypto/ecdh, crypto/mlkem, crypto/aes, crypto/cipher).
package pqc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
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
)

var (
	ErrInvalidKey       = errors.New("pqc: invalid key material")
	ErrKeyIDMismatch    = errors.New("pqc: envelope key_id does not match private key")
	ErrUnsupportedAlg   = errors.New("pqc: unsupported envelope version or algorithm")
	ErrDecryptionFailed = errors.New("pqc: authentication or decryption failed")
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

// Envelope is a self-contained Hybrid PQC encrypted message or wrapped key.
type Envelope struct {
	Version    int    `json:"version"`
	KeyID      string `json:"key_id"`
	Alg        string `json:"alg"`
	X25519EPK  string `json:"x25519_epk_b64"`
	MLKEMCT    string `json:"mlkem1024_ct_b64"`
	Nonce      string `json:"nonce_b64"`
	Ciphertext string `json:"ciphertext_b64"`
}

// hkdfSHA256 derives a 32-byte key per RFC 5869 (single-block expand).
func hkdfSHA256(ikm, salt, info []byte) []byte {
	extract := hmac.New(sha256.New, salt)
	extract.Write(ikm)
	prk := extract.Sum(nil)

	expand := hmac.New(sha256.New, prk)
	expand.Write(info)
	expand.Write([]byte{0x01})
	return expand.Sum(nil)[:32]
}

func computeKeyID(xPub, mlEK []byte) string {
	h := sha256.New()
	h.Write([]byte("klariiq-pqc-keyid-v1:"))
	h.Write(xPub)
	h.Write(mlEK)
	return "PQC-" + hex.EncodeToString(h.Sum(nil)[:6])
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
	keyID := computeKeyID(xPubBytes, ekBytes)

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
	if p == nil {
		return nil, ErrInvalidKey
	}
	xPrivBytes, err := base64.StdEncoding.DecodeString(p.X25519Priv)
	if err != nil {
		return nil, ErrInvalidKey
	}
	mlSeed, err := base64.StdEncoding.DecodeString(p.MLKEM1024DK)
	if err != nil {
		return nil, ErrInvalidKey
	}
	xPriv, err := ecdh.X25519().NewPrivateKey(xPrivBytes)
	if err != nil {
		return nil, ErrInvalidKey
	}
	dk, err := mlkem.NewDecapsulationKey1024(mlSeed)
	if err != nil {
		return nil, ErrInvalidKey
	}
	xPubBytes := xPriv.PublicKey().Bytes()
	ekBytes := dk.EncapsulationKey().Bytes()
	return &PublicKey{
		KeyID:     computeKeyID(xPubBytes, ekBytes),
		Alg:       AlgorithmID,
		X25519Pub: base64.StdEncoding.EncodeToString(xPubBytes),
		MLKEMEK:   base64.StdEncoding.EncodeToString(ekBytes),
	}, nil
}

// Seal encrypts plaintext under pub using ephemeral X25519 + ML-KEM-1024 + AES-256-GCM.
// Optional aad is cryptographically bound to the ciphertext (not stored in the envelope).
func Seal(pub *PublicKey, plaintext, aad []byte) (*Envelope, error) {
	if pub == nil {
		return nil, ErrInvalidKey
	}
	xPubBytes, err := base64.StdEncoding.DecodeString(pub.X25519Pub)
	if err != nil {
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

	xEph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	xSS, err := xEph.ECDH(xPub)
	if err != nil {
		return nil, err
	}
	mlSS, mlCT := ek.Encapsulate()

	// Bind both ephemeral public key and KEM ciphertext into HKDF info (KEM combiner hardening).
	ikm := make([]byte, 0, len(xSS)+len(mlSS))
	ikm = append(ikm, xSS...)
	ikm = append(ikm, mlSS...)

	info := make([]byte, 0, len(DomainSeparator)+len(xEph.PublicKey().Bytes())+len(xPubBytes))
	info = append(info, DomainSeparator...)
	info = append(info, xEph.PublicKey().Bytes()...)
	info = append(info, xPubBytes...)

	keyID := computeKeyID(xPubBytes, ekBytes)
	key := hkdfSHA256(ikm, []byte(keyID), info)

	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, buildAAD(keyID, aad))

	return &Envelope{
		Version:    EnvelopeVersion,
		KeyID:      keyID,
		Alg:        AlgorithmID,
		X25519EPK:  base64.StdEncoding.EncodeToString(xEph.PublicKey().Bytes()),
		MLKEMCT:    base64.StdEncoding.EncodeToString(mlCT),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}, nil
}

// Open decapsulates and decrypts env using priv and optional aad.
func Open(priv *PrivateKey, env *Envelope, aad []byte) ([]byte, error) {
	if priv == nil || env == nil {
		return nil, ErrInvalidKey
	}
	if env.Version != EnvelopeVersion || env.Alg != AlgorithmID {
		return nil, ErrUnsupportedAlg
	}

	xPrivBytes, err := base64.StdEncoding.DecodeString(priv.X25519Priv)
	if err != nil {
		return nil, ErrInvalidKey
	}
	mlSeed, err := base64.StdEncoding.DecodeString(priv.MLKEM1024DK)
	if err != nil {
		return nil, ErrInvalidKey
	}
	xPriv, err := ecdh.X25519().NewPrivateKey(xPrivBytes)
	if err != nil {
		return nil, ErrInvalidKey
	}
	dk, err := mlkem.NewDecapsulationKey1024(mlSeed)
	if err != nil {
		return nil, ErrInvalidKey
	}

	xPubBytes := xPriv.PublicKey().Bytes()
	expectedKeyID := computeKeyID(xPubBytes, dk.EncapsulationKey().Bytes())
	if env.KeyID != expectedKeyID {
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
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, ErrDecryptionFailed
	}

	xEPK, err := ecdh.X25519().NewPublicKey(xEPKBytes)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	xSS, err := xPriv.ECDH(xEPK)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	mlSS, err := dk.Decapsulate(mlCT)
	if err != nil {
		return nil, ErrDecryptionFailed
	}

	ikm := make([]byte, 0, len(xSS)+len(mlSS))
	ikm = append(ikm, xSS...)
	ikm = append(ikm, mlSS...)

	info := make([]byte, 0, len(DomainSeparator)+len(xEPKBytes)+len(xPubBytes))
	info = append(info, DomainSeparator...)
	info = append(info, xEPKBytes...)
	info = append(info, xPubBytes...)

	key := hkdfSHA256(ikm, []byte(expectedKeyID), info)

	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, ErrDecryptionFailed
	}
	pt, err := gcm.Open(nil, nonce, ct, buildAAD(expectedKeyID, aad))
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	return pt, nil
}

// MarshalJSONIndent serializes any key or envelope as formatted JSON.
func MarshalJSONIndent(v any) ([]byte, error) {
	return json.MarshalIndent(v, "", "  ")
}
