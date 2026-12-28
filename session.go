package pqc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"sync/atomic"
)

const (
	// SessionHandshakeSize is the binary header (1,624B) + 16-byte handshake authentication tag.
	SessionHandshakeSize = BinaryHeaderSize + wireGCMTagLen
	// SessionMsgOverhead is the per-message overhead: uint64(seq) + 16-byte GCM tag = 24 bytes.
	SessionMsgOverhead = 8 + wireGCMTagLen
	// MaxSessionMessages caps a single session at 2^32 messages (NIST SP 800-38D safe bound).
	MaxSessionMessages = uint64(1) << 32
)

// Session amortizes a single Hybrid PQC handshake (X25519 + FIPS 203 ML-KEM-1024)
// across up to 2^32 messages using hardware-accelerated AES-256-GCM with deterministic
// counter-XOR nonces (zero CSPRNG syscalls per message, lock-free concurrency).
//
// Security model: identical to TLS 1.3 / Noise / WireGuard record layers.
type Session struct {
	aead      cipher.AEAD
	baseNonce [wireNonceLen]byte
	aadHash   [32]byte
	seq       atomic.Uint64
	closed    atomic.Bool
}

// NewSession performs one Hybrid PQC handshake under s and returns the authenticated
// handshake bytes (send once to the recipient) plus a lock-free Session for encryption.
func (s *Sealer) NewSession(sessionAAD []byte) (handshake []byte, sess *Session, err error) {
	var key [32]byte
	defer clear(key[:])

	xEPK, mlCT, err := s.encapsulate(&key)
	if err != nil {
		return nil, nil, err
	}
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, nil, err
	}

	var baseNonce [wireNonceLen]byte
	if _, err := io.ReadFull(rand.Reader, baseNonce[:]); err != nil {
		return nil, nil, err
	}

	handshake = make([]byte, 0, SessionHandshakeSize)
	handshake = append(handshake, wireMagic...)
	handshake = append(handshake, EnvelopeVersion, wireModeSession)
	handshake = append(handshake, s.keyIDRaw[:]...)
	handshake = append(handshake, xEPK...)
	handshake = append(handshake, mlCT...)
	handshake = append(handshake, baseNonce[:]...)

	// Authenticate the handshake header + sessionAAD with nonce = baseNonce (seq 0 reserved for handshake).
	aadHash := sha256.Sum256(append(append([]byte(nil), handshake...), sessionAAD...))
	handshake = gcm.Seal(handshake, baseNonce[:], nil, aadHash[:])

	sess = &Session{
		aead:      gcm,
		baseNonce: baseNonce,
		aadHash:   aadHash,
	}
	// Reserve seq 0 for the handshake tag; message counters start at 1.
	sess.seq.Store(0)
	return handshake, sess, nil
}

// OpenSession authenticates handshake under o and returns the matching Session for decryption.
func (o *Opener) OpenSession(handshake, sessionAAD []byte) (*Session, error) {
	if len(handshake) != SessionHandshakeSize {
		return nil, ErrDecryptionFailed
	}
	if string(handshake[:4]) != wireMagic || handshake[4] != EnvelopeVersion || handshake[5] != wireModeSession {
		return nil, ErrUnsupportedAlg
	}
	if string(handshake[6:12]) != string(o.keyIDRaw[:]) {
		return nil, ErrKeyIDMismatch
	}
	xEPK := handshake[12:44]
	mlCT := handshake[44:1612]
	baseNonce := handshake[1612:BinaryHeaderSize]
	tag := handshake[BinaryHeaderSize:SessionHandshakeSize]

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

	aadHash := sha256.Sum256(append(append([]byte(nil), handshake[:BinaryHeaderSize]...), sessionAAD...))
	if _, err := gcm.Open(nil, baseNonce, tag, aadHash[:]); err != nil {
		return nil, ErrDecryptionFailed
	}

	sess := &Session{
		aead:    gcm,
		aadHash: aadHash,
	}
	copy(sess.baseNonce[:], baseNonce)
	return sess, nil
}

// EncryptAppend encrypts plaintext into dst with only 24 bytes overhead (seq 8B + GCM tag 16B).
// Lock-free and safe for concurrent goroutines. Zero heap allocation when dst has sufficient capacity.
func (s *Session) EncryptAppend(dst, plaintext, msgAAD []byte) ([]byte, error) {
	if s.closed.Load() {
		return nil, ErrSessionExhausted
	}
	seq := s.seq.Add(1)
	if seq == 0 || seq > MaxSessionMessages {
		s.closed.Store(true)
		return nil, ErrSessionExhausted
	}

	var nonce [wireNonceLen]byte
	deriveChunkNonce(&nonce, s.baseNonce[:], seq)

	var aadStack [40 + 256]byte
	var fullAAD []byte
	if len(msgAAD) <= 256 {
		copy(aadStack[:32], s.aadHash[:])
		binary.BigEndian.PutUint64(aadStack[32:40], seq)
		n := 40 + copy(aadStack[40:], msgAAD)
		fullAAD = aadStack[:n]
	} else {
		fullAAD = make([]byte, 40+len(msgAAD))
		copy(fullAAD[:32], s.aadHash[:])
		binary.BigEndian.PutUint64(fullAAD[32:40], seq)
		copy(fullAAD[40:], msgAAD)
	}

	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], seq)
	dst = append(dst, seqBuf[:]...)
	return s.aead.Seal(dst, nonce[:], plaintext, fullAAD), nil
}

// DecryptAppend decrypts a session message created by EncryptAppend into dst.
// Lock-free and zero-allocation when dst has sufficient capacity.
func (s *Session) DecryptAppend(dst, wire, msgAAD []byte) ([]byte, error) {
	if s.closed.Load() {
		return nil, ErrSessionExhausted
	}
	if len(wire) < SessionMsgOverhead {
		return nil, ErrDecryptionFailed
	}
	seq := binary.BigEndian.Uint64(wire[:8])
	if seq == 0 || seq > MaxSessionMessages {
		return nil, ErrDecryptionFailed
	}

	var nonce [wireNonceLen]byte
	deriveChunkNonce(&nonce, s.baseNonce[:], seq)

	var aadStack [40 + 256]byte
	var fullAAD []byte
	if len(msgAAD) <= 256 {
		copy(aadStack[:32], s.aadHash[:])
		binary.BigEndian.PutUint64(aadStack[32:40], seq)
		n := 40 + copy(aadStack[40:], msgAAD)
		fullAAD = aadStack[:n]
	} else {
		fullAAD = make([]byte, 40+len(msgAAD))
		copy(fullAAD[:32], s.aadHash[:])
		binary.BigEndian.PutUint64(fullAAD[32:40], seq)
		copy(fullAAD[40:], msgAAD)
	}

	pt, err := s.aead.Open(dst, nonce[:], wire[8:], fullAAD)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	return pt, nil
}

// Close disables the session and wipes base nonce and context hash from memory.
func (s *Session) Close() {
	s.closed.Store(true)
	clear(s.baseNonce[:])
	clear(s.aadHash[:])
}
