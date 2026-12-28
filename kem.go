package pqc

import (
	"crypto/mlkem"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"github.com/cdbp-manager/klariiq-pqc/kpqc/ntruplus"
	"github.com/cdbp-manager/klariiq-pqc/kpqc/smaugt"
)

// KEMSuite identifies the post-quantum KEM combined with classical X25519 in a
// Hybrid PQC envelope, stream, or session.
type KEMSuite string

const (
	// SuiteMLKEM1024 is the default NIST FIPS 203 Category 5 suite (also in NIS KCMVP 7-algorithm list).
	SuiteMLKEM1024 KEMSuite = "ML-KEM-1024"

	// Korean KpqC standardized KEM finalists (2025): SMAUG-T v1.1.1
	SuiteSMAUGT1 KEMSuite = "SMAUG-T1"
	SuiteSMAUGT3 KEMSuite = "SMAUG-T3"
	SuiteSMAUGT5 KEMSuite = "SMAUG-T5"

	// Korean KpqC standardized KEM finalists (2025): NTRU+
	SuiteNTRUPlus768  KEMSuite = "NTRU+768"
	SuiteNTRUPlus864  KEMSuite = "NTRU+864"
	SuiteNTRUPlus1152 KEMSuite = "NTRU+1152"
)

const (
	wireVersionV2 = 2

	suiteWireMLKEM1024    byte = 0x01
	suiteWireSMAUGT1      byte = 0x11
	suiteWireSMAUGT3      byte = 0x13
	suiteWireSMAUGT5      byte = 0x15
	suiteWireNTRUPlus768  byte = 0x21
	suiteWireNTRUPlus864  byte = 0x23
	suiteWireNTRUPlus1152 byte = 0x25

	// maxKEMCTLen is the largest ciphertext across all built-in suites (NTRU+1152 = 1728 B).
	maxKEMCTLen = 1728
	// v2HeaderFixedBytes = magic(4) + ver(1) + mode(1) + suiteID(1) + keyID(6) + xEPK(32) + ctLen(2) + nonce(12) = 59.
	v2HeaderFixedBytes = 4 + 1 + 1 + 1 + wireKeyIDLen + wireX25519PubLen + 2 + wireNonceLen
	// maxWireHeaderSize fits both v1 (1624 B) and v2 (up to 59 + 1728 = 1787 B) strictly on the stack.
	maxWireHeaderSize = v2HeaderFixedBytes + maxKEMCTLen
)

type suiteSpec struct {
	suite    KEMSuite
	wireID   byte
	algID    string
	ctLen    int
	domain   string
	standard string
}

var suiteRegistry = map[KEMSuite]suiteSpec{
	SuiteMLKEM1024: {
		suite:    SuiteMLKEM1024,
		wireID:   suiteWireMLKEM1024,
		algID:    AlgorithmID,
		ctLen:    mlkem.CiphertextSize1024,
		domain:   DomainSeparator,
		standard: "NIST FIPS 203 / KCMVP",
	},
	SuiteSMAUGT1: {
		suite:    SuiteSMAUGT1,
		wireID:   suiteWireSMAUGT1,
		algID:    "X25519+SMAUG-T1+HKDF-SHA256+AES-256-GCM",
		ctLen:    smaugt.GetParams(smaugt.SMAUGT1).CiphertextSize,
		domain:   "klariiq-hybrid-pqc-envelope-v2:SMAUG-T1",
		standard: "KpqC (SMAUG-T v1.1.1)",
	},
	SuiteSMAUGT3: {
		suite:    SuiteSMAUGT3,
		wireID:   suiteWireSMAUGT3,
		algID:    "X25519+SMAUG-T3+HKDF-SHA256+AES-256-GCM",
		ctLen:    smaugt.GetParams(smaugt.SMAUGT3).CiphertextSize,
		domain:   "klariiq-hybrid-pqc-envelope-v2:SMAUG-T3",
		standard: "KpqC (SMAUG-T v1.1.1)",
	},
	SuiteSMAUGT5: {
		suite:    SuiteSMAUGT5,
		wireID:   suiteWireSMAUGT5,
		algID:    "X25519+SMAUG-T5+HKDF-SHA256+AES-256-GCM",
		ctLen:    smaugt.GetParams(smaugt.SMAUGT5).CiphertextSize,
		domain:   "klariiq-hybrid-pqc-envelope-v2:SMAUG-T5",
		standard: "KpqC (SMAUG-T v1.1.1)",
	},
	SuiteNTRUPlus768: {
		suite:    SuiteNTRUPlus768,
		wireID:   suiteWireNTRUPlus768,
		algID:    "X25519+NTRU+768+HKDF-SHA256+AES-256-GCM",
		ctLen:    ntruplus.GetParams(ntruplus.NTRUPlus768).CiphertextSize,
		domain:   "klariiq-hybrid-pqc-envelope-v2:NTRU+768",
		standard: "KpqC (NTRU+)",
	},
	SuiteNTRUPlus864: {
		suite:    SuiteNTRUPlus864,
		wireID:   suiteWireNTRUPlus864,
		algID:    "X25519+NTRU+864+HKDF-SHA256+AES-256-GCM",
		ctLen:    ntruplus.GetParams(ntruplus.NTRUPlus864).CiphertextSize,
		domain:   "klariiq-hybrid-pqc-envelope-v2:NTRU+864",
		standard: "KpqC (NTRU+)",
	},
	SuiteNTRUPlus1152: {
		suite:    SuiteNTRUPlus1152,
		wireID:   suiteWireNTRUPlus1152,
		algID:    "X25519+NTRU+1152+HKDF-SHA256+AES-256-GCM",
		ctLen:    ntruplus.GetParams(ntruplus.NTRUPlus1152).CiphertextSize,
		domain:   "klariiq-hybrid-pqc-envelope-v2:NTRU+1152",
		standard: "KpqC (NTRU+)",
	},
}

// SupportedSuites returns all built-in Hybrid PQC KEM suites in canonical order.
func SupportedSuites() []KEMSuite {
	return []KEMSuite{
		SuiteMLKEM1024,
		SuiteSMAUGT1,
		SuiteSMAUGT3,
		SuiteSMAUGT5,
		SuiteNTRUPlus768,
		SuiteNTRUPlus864,
		SuiteNTRUPlus1152,
	}
}

// ParseSuite parses a case-insensitive suite name or CLI alias
// (e.g. "ml-kem-1024", "mlkem1024", "smaug-t5", "ntru+1152", "ntruplus1152").
func ParseSuite(name string) (KEMSuite, error) {
	norm := strings.ToLower(strings.TrimSpace(name))
	norm = strings.ReplaceAll(norm, "_", "-")
	switch norm {
	case "", "ml-kem-1024", "mlkem1024", "mlkem", "nist":
		return SuiteMLKEM1024, nil
	case "smaug-t1", "smaugt1", "smaug1":
		return SuiteSMAUGT1, nil
	case "smaug-t3", "smaugt3", "smaug3":
		return SuiteSMAUGT3, nil
	case "smaug-t5", "smaugt5", "smaug5", "smaug-t", "smaugt":
		return SuiteSMAUGT5, nil
	case "ntru+768", "ntruplus768", "ntruplus-768":
		return SuiteNTRUPlus768, nil
	case "ntru+864", "ntruplus864", "ntruplus-864":
		return SuiteNTRUPlus864, nil
	case "ntru+1152", "ntruplus1152", "ntruplus-1152", "ntru+", "ntruplus":
		return SuiteNTRUPlus1152, nil
	default:
		return "", fmt.Errorf("%w: unknown KEM suite %q", ErrUnsupportedAlg, name)
	}
}

// AlgorithmID returns the canonical hybrid algorithm identifier string for the suite.
func (s KEMSuite) AlgorithmID() string {
	if spec, ok := suiteRegistry[s]; ok {
		return spec.algID
	}
	return ""
}

// HeaderSize returns the exact binary/stream header size in bytes for this suite.
func (s KEMSuite) HeaderSize() int {
	spec, ok := suiteRegistry[s]
	if !ok {
		return 0
	}
	if s == SuiteMLKEM1024 {
		return BinaryHeaderSize
	}
	return v2HeaderFixedBytes + spec.ctLen
}

func suiteFromAlg(alg string) (suiteSpec, bool) {
	if alg == "" || alg == AlgorithmID {
		return suiteRegistry[SuiteMLKEM1024], true
	}
	for _, spec := range suiteRegistry {
		if spec.algID == alg {
			return spec, true
		}
	}
	return suiteSpec{}, false
}

// pqEncapsulator abstracts a pre-expanded post-quantum encapsulation key.
type pqEncapsulator interface {
	Encapsulate() (sharedKey, ciphertext []byte)
	Bytes() []byte
}

// pqDecapsulator abstracts a pre-expanded post-quantum decapsulation key.
type pqDecapsulator interface {
	Decapsulate(ciphertext []byte) (sharedKey []byte, err error)
	PublicBytes() ([]byte, error)
}

type mlkem1024Encap struct{ ek *mlkem.EncapsulationKey1024 }

func (m mlkem1024Encap) Encapsulate() ([]byte, []byte) { return m.ek.Encapsulate() }
func (m mlkem1024Encap) Bytes() []byte                 { return m.ek.Bytes() }

type mlkem1024Decap struct{ dk *mlkem.DecapsulationKey1024 }

func (m mlkem1024Decap) Decapsulate(ct []byte) ([]byte, error) { return m.dk.Decapsulate(ct) }
func (m mlkem1024Decap) PublicBytes() ([]byte, error)          { return m.dk.EncapsulationKey().Bytes(), nil }

type smaugtEncap struct{ ek *smaugt.EncapsulationKey }

func (s smaugtEncap) Encapsulate() ([]byte, []byte) { return s.ek.Encapsulate() }
func (s smaugtEncap) Bytes() []byte                 { return s.ek.Bytes() }

type smaugtDecap struct{ dk *smaugt.DecapsulationKey }

func (s smaugtDecap) Decapsulate(ct []byte) ([]byte, error) { return s.dk.Decapsulate(ct) }
func (s smaugtDecap) PublicBytes() ([]byte, error)          { return s.dk.EncapsulationKey().Bytes(), nil }

type ntruplusEncap struct{ ek *ntruplus.EncapsulationKey }

func (n ntruplusEncap) Encapsulate() ([]byte, []byte) { return n.ek.Encapsulate() }
func (n ntruplusEncap) Bytes() []byte                 { return n.ek.Bytes() }

type ntruplusDecap struct {
	dk *ntruplus.DecapsulationKey
	pk []byte // optional cached pk bytes when derived from PrivateKey
}

func (n ntruplusDecap) Decapsulate(ct []byte) ([]byte, error) { return n.dk.Decapsulate(ct) }
func (n ntruplusDecap) PublicBytes() ([]byte, error) {
	if len(n.pk) == 0 {
		return nil, ErrInvalidKey
	}
	out := make([]byte, len(n.pk))
	copy(out, n.pk)
	return out, nil
}

func generatePQKey(suite KEMSuite) (ekBytes, dkBytes []byte, err error) {
	switch suite {
	case SuiteMLKEM1024:
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, nil, err
		}
		return dk.EncapsulationKey().Bytes(), dk.Bytes(), nil
	case SuiteSMAUGT1:
		dk, ek, err := smaugt.GenerateKey(smaugt.SMAUGT1)
		if err != nil {
			return nil, nil, err
		}
		return ek.Bytes(), dk.Bytes(), nil
	case SuiteSMAUGT3:
		dk, ek, err := smaugt.GenerateKey(smaugt.SMAUGT3)
		if err != nil {
			return nil, nil, err
		}
		return ek.Bytes(), dk.Bytes(), nil
	case SuiteSMAUGT5:
		dk, ek, err := smaugt.GenerateKey(smaugt.SMAUGT5)
		if err != nil {
			return nil, nil, err
		}
		return ek.Bytes(), dk.Bytes(), nil
	case SuiteNTRUPlus768:
		dk, ek, err := ntruplus.GenerateKey(ntruplus.NTRUPlus768)
		if err != nil {
			return nil, nil, err
		}
		return ek.Bytes(), dk.Bytes(), nil
	case SuiteNTRUPlus864:
		dk, ek, err := ntruplus.GenerateKey(ntruplus.NTRUPlus864)
		if err != nil {
			return nil, nil, err
		}
		return ek.Bytes(), dk.Bytes(), nil
	case SuiteNTRUPlus1152:
		dk, ek, err := ntruplus.GenerateKey(ntruplus.NTRUPlus1152)
		if err != nil {
			return nil, nil, err
		}
		return ek.Bytes(), dk.Bytes(), nil
	default:
		return nil, nil, ErrUnsupportedAlg
	}
}

func parsePQEncapsulator(suite KEMSuite, raw []byte) (pqEncapsulator, error) {
	switch suite {
	case SuiteMLKEM1024:
		ek, err := mlkem.NewEncapsulationKey1024(raw)
		if err != nil {
			return nil, ErrInvalidKey
		}
		return mlkem1024Encap{ek: ek}, nil
	case SuiteSMAUGT1:
		ek, err := smaugt.NewEncapsulationKey(smaugt.SMAUGT1, raw)
		if err != nil {
			return nil, ErrInvalidKey
		}
		return smaugtEncap{ek: ek}, nil
	case SuiteSMAUGT3:
		ek, err := smaugt.NewEncapsulationKey(smaugt.SMAUGT3, raw)
		if err != nil {
			return nil, ErrInvalidKey
		}
		return smaugtEncap{ek: ek}, nil
	case SuiteSMAUGT5:
		ek, err := smaugt.NewEncapsulationKey(smaugt.SMAUGT5, raw)
		if err != nil {
			return nil, ErrInvalidKey
		}
		return smaugtEncap{ek: ek}, nil
	case SuiteNTRUPlus768:
		ek, err := ntruplus.NewEncapsulationKey(ntruplus.NTRUPlus768, raw)
		if err != nil {
			return nil, ErrInvalidKey
		}
		return ntruplusEncap{ek: ek}, nil
	case SuiteNTRUPlus864:
		ek, err := ntruplus.NewEncapsulationKey(ntruplus.NTRUPlus864, raw)
		if err != nil {
			return nil, ErrInvalidKey
		}
		return ntruplusEncap{ek: ek}, nil
	case SuiteNTRUPlus1152:
		ek, err := ntruplus.NewEncapsulationKey(ntruplus.NTRUPlus1152, raw)
		if err != nil {
			return nil, ErrInvalidKey
		}
		return ntruplusEncap{ek: ek}, nil
	default:
		return nil, ErrUnsupportedAlg
	}
}

func parsePQDecapsulator(suite KEMSuite, dkRaw, ekRaw []byte) (pqDecapsulator, error) {
	switch suite {
	case SuiteMLKEM1024:
		dk, err := mlkem.NewDecapsulationKey1024(dkRaw)
		if err != nil {
			return nil, ErrInvalidKey
		}
		return mlkem1024Decap{dk: dk}, nil
	case SuiteSMAUGT1:
		dk, err := smaugt.NewDecapsulationKey(smaugt.SMAUGT1, dkRaw)
		if err != nil {
			return nil, ErrInvalidKey
		}
		return smaugtDecap{dk: dk}, nil
	case SuiteSMAUGT3:
		dk, err := smaugt.NewDecapsulationKey(smaugt.SMAUGT3, dkRaw)
		if err != nil {
			return nil, ErrInvalidKey
		}
		return smaugtDecap{dk: dk}, nil
	case SuiteSMAUGT5:
		dk, err := smaugt.NewDecapsulationKey(smaugt.SMAUGT5, dkRaw)
		if err != nil {
			return nil, ErrInvalidKey
		}
		return smaugtDecap{dk: dk}, nil
	case SuiteNTRUPlus768:
		dk, err := ntruplus.NewDecapsulationKey(ntruplus.NTRUPlus768, dkRaw)
		if err != nil {
			return nil, ErrInvalidKey
		}
		return ntruplusDecap{dk: dk, pk: ekRaw}, nil
	case SuiteNTRUPlus864:
		dk, err := ntruplus.NewDecapsulationKey(ntruplus.NTRUPlus864, dkRaw)
		if err != nil {
			return nil, ErrInvalidKey
		}
		return ntruplusDecap{dk: dk, pk: ekRaw}, nil
	case SuiteNTRUPlus1152:
		dk, err := ntruplus.NewDecapsulationKey(ntruplus.NTRUPlus1152, dkRaw)
		if err != nil {
			return nil, ErrInvalidKey
		}
		return ntruplusDecap{dk: dk, pk: ekRaw}, nil
	default:
		return nil, ErrUnsupportedAlg
	}
}

// appendWireHeader appends a v1 (ML-KEM-1024) or v2 (agile KpqC) binary header onto dst.
func appendWireHeader(dst []byte, mode byte, spec suiteSpec, keyIDRaw [wireKeyIDLen]byte, xEPK, kemCT, nonce []byte) []byte {
	dst = append(dst, wireMagic...)
	if spec.suite == SuiteMLKEM1024 {
		dst = append(dst, EnvelopeVersion, mode)
		dst = append(dst, keyIDRaw[:]...)
		dst = append(dst, xEPK...)
		dst = append(dst, kemCT...)
		dst = append(dst, nonce...)
		return dst
	}
	dst = append(dst, wireVersionV2, mode, spec.wireID)
	dst = append(dst, keyIDRaw[:]...)
	dst = append(dst, xEPK...)
	var ctLenBuf [2]byte
	binary.BigEndian.PutUint16(ctLenBuf[:], uint16(len(kemCT)))
	dst = append(dst, ctLenBuf[:]...)
	dst = append(dst, kemCT...)
	dst = append(dst, nonce...)
	return dst
}

// parseWireHeader validates a v1 or v2 binary header from wire in-place.
func parseWireHeader(wire []byte, expectedMode byte, spec suiteSpec, expectedKeyID [wireKeyIDLen]byte) (hdrLen int, xEPK, kemCT, nonce []byte, err error) {
	if len(wire) < 12 || string(wire[:4]) != wireMagic {
		return 0, nil, nil, nil, ErrUnsupportedAlg
	}
	ver := wire[4]
	mode := wire[5]
	if mode != expectedMode {
		return 0, nil, nil, nil, ErrUnsupportedAlg
	}
	if ver == EnvelopeVersion {
		if spec.suite != SuiteMLKEM1024 {
			return 0, nil, nil, nil, ErrUnsupportedAlg
		}
		if len(wire) < BinaryHeaderSize {
			return 0, nil, nil, nil, ErrDecryptionFailed
		}
		if string(wire[6:12]) != string(expectedKeyID[:]) {
			return 0, nil, nil, nil, ErrKeyIDMismatch
		}
		return BinaryHeaderSize, wire[12:44], wire[44:1612], wire[1612:BinaryHeaderSize], nil
	}
	if ver == wireVersionV2 {
		if len(wire) < v2HeaderFixedBytes {
			return 0, nil, nil, nil, ErrDecryptionFailed
		}
		if wire[6] != spec.wireID {
			return 0, nil, nil, nil, ErrUnsupportedAlg
		}
		if string(wire[7:13]) != string(expectedKeyID[:]) {
			return 0, nil, nil, nil, ErrKeyIDMismatch
		}
		ctLen := int(binary.BigEndian.Uint16(wire[45:47]))
		if ctLen != spec.ctLen {
			return 0, nil, nil, nil, ErrDecryptionFailed
		}
		total := v2HeaderFixedBytes + ctLen
		if len(wire) < total {
			return 0, nil, nil, nil, ErrDecryptionFailed
		}
		return total, wire[13:45], wire[47 : 47+ctLen], wire[47+ctLen : total], nil
	}
	return 0, nil, nil, nil, ErrUnsupportedAlg
}

// readWireHeader reads and validates a v1 or v2 binary stream header from r into buf.
func readWireHeader(r io.Reader, buf *[maxWireHeaderSize]byte, expectedMode byte, spec suiteSpec, expectedKeyID [wireKeyIDLen]byte) (header, xEPK, kemCT, nonce []byte, err error) {
	if _, err := io.ReadFull(r, buf[:6]); err != nil {
		return nil, nil, nil, nil, ErrDecryptionFailed
	}
	if string(buf[:4]) != wireMagic || buf[5] != expectedMode {
		return nil, nil, nil, nil, ErrUnsupportedAlg
	}
	var total int
	switch buf[4] {
	case EnvelopeVersion:
		if spec.suite != SuiteMLKEM1024 {
			return nil, nil, nil, nil, ErrUnsupportedAlg
		}
		total = BinaryHeaderSize
	case wireVersionV2:
		total = v2HeaderFixedBytes + spec.ctLen
	default:
		return nil, nil, nil, nil, ErrUnsupportedAlg
	}
	if _, err := io.ReadFull(r, buf[6:total]); err != nil {
		return nil, nil, nil, nil, ErrDecryptionFailed
	}
	hdrLen, xEPK, kemCT, nonce, err := parseWireHeader(buf[:total], expectedMode, spec, expectedKeyID)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return buf[:hdrLen], xEPK, kemCT, nonce, nil
}
