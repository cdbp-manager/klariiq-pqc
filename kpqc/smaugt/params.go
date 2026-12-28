// Package smaugt implements the Korean Post-Quantum Cryptography (KpqC)
// standardized Key Encapsulation Mechanism SMAUG-T v1.1.1 (SMAUG-T1, SMAUG-T3,
// SMAUG-T5) in 100% pure Go with zero external dependencies.
//
// All cryptographic primitives rely exclusively on the Go standard library
// (crypto/rand, crypto/sha3, crypto/subtle).
//
// Attribution: Derived from the official MIT-licensed SMAUG-T v1.1.1 reference
// specification (Copyright 2026 Team SMAUG-T, https://github.com/CryptoLabInc/SMAUG-T).
package smaugt

const (
	polyN          = 256
	maxK           = 4
	deltaBytes     = 32
	tBytes         = 32
	msgBytes       = 32
	cryptoBytes    = 32
	pkSeedBytes    = 32
	skPolyBytes    = 64
	hwtSeedBytes   = (16 * 308) / 8 // 616 bytes
	dgRandBits     = 10
	dgSeedLen      = (dgRandBits * polyN) / 64 // 40 uint64s
	decAdd         = 0x4000
	modulus16LogT  = 15
	maxCBDSeed     = 128
	maxPKPolyBytes = (11 * polyN) / 8 // 352
	maxCTBytes     = 1376
	maxPKBytes     = 1440
	maxSKBytes     = 1728
)

// Variant identifies an official KpqC SMAUG-T parameter set.
type Variant int

const (
	// SMAUGT1 (Mode 1) provides NIST Security Category 1 (~128-bit PQ security).
	SMAUGT1 Variant = iota + 1
	// SMAUGT3 (Mode 3) provides NIST Security Category 3 (~192-bit PQ security).
	SMAUGT3
	// SMAUGT5 (Mode 5) provides NIST Security Category 5 (~256-bit PQ security).
	SMAUGT5
)

// Params describes the sizes and algebraic constants of a SMAUG-T parameter set.
type Params struct {
	Variant        Variant
	Name           string
	K              int
	LogQ           int
	LogP           int
	LogPPrime      int
	HS             int
	CBDSeedBytes   int
	Mod16LogQ      uint
	Mod16LogP      uint
	Mod16LogPPrime uint
	RdAdd          uint16
	RdAnd          uint16
	RdAdd2         uint16
	RdAnd2         uint16
	PKPolyBytes    int
	PKPolyVecBytes int
	CTPoly1Bytes   int
	CTPolyVecBytes int
	CTPoly2Bytes   int
	PKESKBytes     int
	PublicKeySize  int
	SecretKeySize  int
	CiphertextSize int
	SharedKeySize  int
}

// GetParams returns the official parameter set for v, or nil if invalid.
func GetParams(v Variant) *Params {
	switch v {
	case SMAUGT1:
		return &paramsMode1
	case SMAUGT3:
		return &paramsMode3
	case SMAUGT5:
		return &paramsMode5
	default:
		return nil
	}
}

var paramsMode1 = Params{
	Variant:        SMAUGT1,
	Name:           "SMAUG-T1",
	K:              2,
	LogQ:           10,
	LogP:           8,
	LogPPrime:      5,
	HS:             70,
	CBDSeedBytes:   (3 * polyN) / 8, // 96
	Mod16LogQ:      6,
	Mod16LogP:      8,
	Mod16LogPPrime: 11,
	RdAdd:          0x0080,
	RdAnd:          0xff00,
	RdAdd2:         0x0400,
	RdAnd2:         0xf800,
	PKPolyBytes:    320,
	PKPolyVecBytes: 640,
	CTPoly1Bytes:   256,
	CTPolyVecBytes: 512,
	CTPoly2Bytes:   160,
	PKESKBytes:     128,
	PublicKeySize:  672,
	SecretKeySize:  832,
	CiphertextSize: 672,
	SharedKeySize:  32,
}

var paramsMode3 = Params{
	Variant:        SMAUGT3,
	Name:           "SMAUG-T3",
	K:              3,
	LogQ:           11,
	LogP:           9,
	LogPPrime:      4,
	HS:             88,
	CBDSeedBytes:   (2 * polyN) / 8, // 64
	Mod16LogQ:      5,
	Mod16LogP:      7,
	Mod16LogPPrime: 12,
	RdAdd:          0x0040,
	RdAnd:          0xff80,
	RdAdd2:         0x0800,
	RdAnd2:         0xf000,
	PKPolyBytes:    352,
	PKPolyVecBytes: 1056,
	CTPoly1Bytes:   288,
	CTPolyVecBytes: 864,
	CTPoly2Bytes:   128,
	PKESKBytes:     192,
	PublicKeySize:  1088,
	SecretKeySize:  1312,
	CiphertextSize: 992,
	SharedKeySize:  32,
}

var paramsMode5 = Params{
	Variant:        SMAUGT5,
	Name:           "SMAUG-T5",
	K:              4,
	LogQ:           11,
	LogP:           9,
	LogPPrime:      7,
	HS:             87,
	CBDSeedBytes:   (4 * polyN) / 8, // 128
	Mod16LogQ:      5,
	Mod16LogP:      7,
	Mod16LogPPrime: 9,
	RdAdd:          0x0040,
	RdAnd:          0xff80,
	RdAdd2:         0x0100,
	RdAnd2:         0xfe00,
	PKPolyBytes:    352,
	PKPolyVecBytes: 1408,
	CTPoly1Bytes:   288,
	CTPolyVecBytes: 1152,
	CTPoly2Bytes:   224,
	PKESKBytes:     256,
	PublicKeySize:  1440,
	SecretKeySize:  1728,
	CiphertextSize: 1376,
	SharedKeySize:  32,
}
