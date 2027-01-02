# KLARiiQ Hybrid PQC (`klariiq-pqc`)

**English** | [한국어](README.ko.md)

[![CI](https://github.com/cdbp-manager/klariiq-pqc/actions/workflows/ci.yml/badge.svg)](https://github.com/cdbp-manager/klariiq-pqc/actions/workflows/ci.yml)
[![Go 1.24+](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go)](https://go.dev/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0-2C323C)](go.mod)
[![NIST FIPS 203 ML-KEM](https://img.shields.io/badge/NIST-ML--KEM--1024-2C323C)](https://csrc.nist.gov/pubs/fips/203/final)
[![Korean KpqC](https://img.shields.io/badge/KpqC-SMAUG--T%20%7C%20NTRU%2B-E0002B)](BENCHMARKS.md)
[![Parallel Stream 18.9 GB/s](https://img.shields.io/badge/Stream-18.9%20GB%2Fs-2C323C)](BENCHMARKS.md)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-2C323C)](LICENSE)

Zero-dependency, ultra-high-throughput pure-Go library and CLI for **Crypto-Agile Hybrid Post-Quantum Envelope, Session & Parallel Stream Encryption**, supporting **NIST FIPS 203 (`ML-KEM-1024`)** and **Korean KpqC standardized KEMs (`SMAUG-T1/3/5`, `NTRU+768/864/1152`)** — developed and open-sourced by **CODEBPLAT Inc. (KLARiiQ)** for transparent cryptographic verification.

---

## Crypto-Agility: NIST FIPS 203 + Korean KpqC (Zero External Dependencies)

Switch post-quantum algorithms with a single parameter — no CGo, no external modules, 100% pure Go:

| Suite (`KEMSuite`) | Standard | Security Level | Ciphertext | 1-Core Seal+Open (4 KiB) | 14-Core Parallel | KAT Verification |
| :--- | :--- | :--- | ---: | ---: | ---: | :--- |
| **`ML-KEM-1024`** *(default)* | NIST FIPS 203 / NIS KCMVP | Category 5 (256-bit) | 1,568 B | 213.2 µs (`9.1 KiB`) | 22.7 µs (~44k/s) | Go stdlib `crypto/mlkem` |
| **`SMAUG-T5`** (`T1`/`T3`) | Korean KpqC v1.1.1 (2025 Finalist) | Category 5 (256-bit) | 1,376 B | **137.6 µs** (`8.7 KiB`) | **15.4 µs (~65k/s)** | **300/300 official KATs PASS** |
| **`NTRU+1152`** (`768`/`864`) | Korean KpqC (2025 Finalist) | Category 5 (256-bit) | 1,728 B | **145.1 µs** (`9.2 KiB`) | **17.1 µs (~59k/s)** | **300/300 official KATs PASS** |

> **Compliance Note**: `klariiq-pqc` implements the official NIST FIPS 203 and KpqC specifications verified bit-for-bit against 600 official KAT vectors (`kpqc/ntruplus` & `kpqc/smaugt`). It is designed for production crypto-agility, public/defense PoCs & BMTs, and transparent auditing; formal KCMVP module certification remains a separate lab validation process for regulated Korean government deployments.

---

## Performance Benchmarks

![KLARiiQ Hybrid PQC Performance Benchmarks](assets/benchmark.svg)

Measured on Apple M3 Max (`go1.25.0`, `darwin/arm64`) with full **X25519 + Post-Quantum KEM + HKDF-SHA256 + AES-256-GCM** enabled and zero external dependencies. Using exact-arithmetic `P = 8,380,417` NTT acceleration, pure-Go `SMAUG-T5` achieves **`18.3 µs` Encaps** (7.3× speedup vs Toom-Cook) and **`64,910` full Hybrid PQC Seal+Open ops/sec** across 14 cores — outperforming Go stdlib `ML-KEM-1024` while remaining 100% KAT-identical. See [BENCHMARKS.md](BENCHMARKS.md) for raw outputs.

| Workload | Latency / op | Throughput | Heap / op | Allocs / op |
| :--- | ---: | ---: | ---: | ---: |
| `Legacy Seal + Open` (4 KiB, JSON, 1C, ML-KEM-1024) | 307.3 µs | ~3,254 ops/s | 64.9 KiB | 55 |
| `Sealer + Opener` (4 KiB, Binary, 1C, ML-KEM-1024) | 213.2 µs | ~4,691 ops/s | **9.1 KiB (-86%)** | **21 (-62%)** |
| **`Sealer + Opener` (4 KiB, Binary, 1C, KpqC SMAUG-T5)** | **137.6 µs** | **~7,268 ops/s** | **8.7 KiB** | **21** |
| **`Sealer + Opener` (4 KiB, Binary, 14C, KpqC SMAUG-T5)** | **15.4 µs** | **~64,910 full KEM+AEAD/s** | **8.7 KiB** | **21** |
| **`Sealer + Opener` (4 KiB, Binary, 1C, KpqC NTRU+1152)** | **145.1 µs** | **~6,892 ops/s** | **9.2 KiB** | **21** |
| **`Sealer + Opener` (4 KiB, Binary, 14C, KpqC NTRU+1152)** | **17.1 µs** | **~58,558 full KEM+AEAD/s** | **9.2 KiB** | **21** |
| **`Session` Enc+Dec (4 KiB, 14C, Any Suite)** | **318 ns** | **~3,147,623 ops/s (12.89 GB/s)** | **672 B** | **4** |
| `SealStream` (16 MiB file, 1C, Any Suite) | 2.73 ms | **6.15 GB/s** (`6,153 MB/s`) | **7.9 KiB (O(1) RAM)** | **16** |
| **`SealStreamParallel` / `OpenStreamParallel` (16 MiB, 14C)** | **0.88–0.92 ms** | **18.32–18.97 GB/s** | 88–95 KiB | ~835 |

---

## Cryptographic Construction

| Component | Algorithm | Standard |
| :--- | :--- | :--- |
| Classical Key Exchange | **X25519** (ephemeral per envelope / session / stream) | RFC 7748 |
| Post-Quantum KEM (Agile) | **ML-KEM-1024** *(default)* · **SMAUG-T1/T3/T5** · **NTRU+768/864/1152** | NIST FIPS 203 · KpqC (2025) |
| Key Derivation (KEM Combiner) | **HKDF-SHA256** (`X25519_ss \|\| PQ_ss`, bound to `key_id`, `suite`, `epk`, `pk`) | RFC 5869 · PKC 2018 |
| Authenticated Encryption | **AES-256-GCM** (96-bit nonce, AAD-bound, hardware AES-NI / ARMv8) | NIST SP 800-38D |

### Security Properties
- **Hybrid Guarantee**: Confidentiality holds as long as **either** classical X25519 **or** the selected post-quantum KEM (`ML-KEM-1024`, `SMAUG-T`, or `NTRU+`) remains unbroken.
- **Cross-Suite Domain Separation**: Each suite uses distinct key IDs, HKDF domain separators, and wire suite tags — making cross-algorithm downgrade or confusion attacks impossible.
- **Backward Compatibility**: `ML-KEM-1024` preserves the exact v1 wire format (`KPQC\x01...`, 1,624-byte header) from `v1.0.0`–`v1.2.0`; KpqC suites use the self-describing v2 agile header (`KPQC\x02...`).
- **Stream Integrity**: `SealStream` / `SealStreamParallel` / `OpenStream` / `OpenStreamParallel` share a 100% identical binary format (CRYPTO 2015 STREAM AEAD) binding full header, caller AAD, 64-bit chunk index, and final-chunk flag into every 64 KiB tag.
- **Lock-Free & Zeroized**: `Sealer`, `Opener`, and `Session` are lock-free across goroutines and wipe ephemeral secrets/keys with `clear()`.
- **Zero Third-Party Dependencies**: `go.mod` has **zero `require` lines** — built 100% on the Go standard library (`crypto/ecdh`, `crypto/mlkem`, `crypto/sha3`, `crypto/aes`, `crypto/cipher`).

---

## Quick Start (Go Library)

```bash
go get github.com/cdbp-manager/klariiq-pqc@v1.3.0
```

### 1. Default (NIST FIPS 203 ML-KEM-1024) or Korean KpqC (`SMAUG-T5` / `NTRU+1152`)

```go
// Default NIST FIPS 203 ML-KEM-1024:
priv, pub, _ := pqc.GenerateKeyPair()

// Or Korean KpqC (Public & Defense option):
// priv, pub, _ := pqc.GenerateKeyPairWithSuite(pqc.SuiteSMAUGT5)
// priv, pub, _ := pqc.GenerateKeyPairWithSuite(pqc.SuiteNTRUPlus1152)

sealer, _ := pqc.NewSealer(pub)   // auto-detects suite, lock-free across goroutines
opener, _ := pqc.NewOpener(priv)

wire, _ := sealer.SealBinary([]byte("Confidential payload"), []byte("doc:2026-001"))
plaintext, _ := opener.OpenBinary(wire, []byte("doc:2026-001"))
```

### 2. Ultra-Fast Hybrid PQC `Session` (3.15M ops/s · 24B overhead)

```go
handshake, tx, _ := sealer.NewSession([]byte("tenant:alpha"))
defer tx.Close()

rx, _ := opener.OpenSession(handshake, []byte("tenant:alpha"))
defer rx.Close()

var wireBuf, plainBuf []byte
wireBuf, _ = tx.EncryptAppend(wireBuf[:0], []byte("record-payload"), []byte("row:1"))
plainBuf, _ = rx.DecryptAppend(plainBuf[:0], wireBuf, []byte("row:1"))
```

### 3. Multi-Core Parallel Streaming (`18.9 GB/s` · works with all NIST & KpqC suites)

```go
_, _ = sealer.SealStreamParallel(dstFile, srcFile, []byte("file:backup.tar"), 0)
_, _ = opener.OpenStreamParallel(outFile, encFile, []byte("file:backup.tar"), 0)
```

### 4. Direct Standalone KpqC Subpackages (Zero Dependencies)

```go
import (
    "github.com/cdbp-manager/klariiq-pqc/kpqc/smaugt"
    "github.com/cdbp-manager/klariiq-pqc/kpqc/ntruplus"
)

dkS, ekS, _ := smaugt.GenerateKey(smaugt.SMAUGT5)
ss1, ct1 := ekS.Encapsulate()
ss2, _ := dkS.Decapsulate(ct1)

dkN, ekN, _ := ntruplus.GenerateKey(ntruplus.NTRUPlus1152)
ss3, ct3 := ekN.Encapsulate()
ss4, _ := dkN.Decapsulate(ct3)
```

## Quick Start (CLI)

```bash
go build -o klariiq-pqc ./cmd/klariiq-pqc

# Generate keys (default: ml-kem-1024; KpqC options: smaug-t1/3/5, ntru+768/864/1152)
./klariiq-pqc keygen -kem ml-kem-1024 -priv pqc_priv.json -pub pqc_pub.json
./klariiq-pqc keygen -kem smaug-t5    -priv smaug_priv.json -pub smaug_pub.json
./klariiq-pqc keygen -kem ntru+1152   -priv ntru_priv.json  -pub ntru_pub.json

# Seal & Open (auto-detects NIST or KpqC suite from key file)
echo "Hello Quantum-Safe World" | ./klariiq-pqc seal -pub smaug_pub.json -aad "gov-v1" -out secret.pqc.json
./klariiq-pqc open -priv smaug_priv.json -aad "gov-v1" -in secret.pqc.json

# Multi-Core Binary Stream (up to 18.9 GB/s)
./klariiq-pqc seal-stream -pub ntru_pub.json -aad "file-v1" -in archive.tar -out archive.tar.kpqc
./klariiq-pqc open-stream -priv ntru_priv.json -aad "file-v1" -in archive.tar.kpqc -out restored.tar
```

---

## Testing & KAT Verification

```bash
# Built-in race tests + embedded official KAT count=0 verification for all 6 KpqC variants
go test -race -v ./...

# Full 600-vector official KpqC KAT verification (optional, point to official .rsp files)
NTRUPLUS_KAT_DIR=/path/to/ntruplus/KAT SMAUGT_KAT_DIR=/path/to/SMAUG-T-1.1.1/kat go test -v ./kpqc/...

# Fuzz wire-format parsers (must never panic on malformed input)
go test -fuzz=FuzzOpenBinaryAndStream -fuzztime=10s .

# Benchmarks
go test -run='^$' -bench=. -benchmem -benchtime=1s ./...
```

## Related Open-Source Projects

- **[`klariiq-probe`](https://github.com/cdbp-manager/klariiq-probe)** — Zero-dependency Go Post-Quantum TLS (`X25519MLKEM768`), 47-day certificate lifespan & CycloneDX 1.6 CBOM scanner.

## Security Policy & Contact

- Please report security vulnerabilities privately via [SECURITY.md](SECURITY.md).
- Third-party specification attributions: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- Learn more about the **KLARiiQ Post-Quantum Security Suite**: https://klariiq.com

## License

Apache License 2.0 — Copyright © 2026-2027 CODEBPLAT Inc.
