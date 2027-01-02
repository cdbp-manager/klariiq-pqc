# KLARiiQ Hybrid PQC (`klariiq-pqc`)

**English** | [한국어](README.ko.md)

[![CI](https://github.com/cdbp-manager/klariiq-pqc/actions/workflows/ci.yml/badge.svg)](https://github.com/cdbp-manager/klariiq-pqc/actions/workflows/ci.yml)
[![Go 1.24+](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go)](https://go.dev/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0-16a34a)](go.mod)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-2C323C)](LICENSE)

Zero-dependency pure-Go library and CLI for **Crypto-Agile Hybrid Post-Quantum Envelope, Session & Parallel Stream Encryption**. Supports **NIST FIPS 203 (`ML-KEM-1024`)** and **Korean KpqC (`SMAUG-T1/3/5`, `NTRU+768/864/1152`)** with up to **18.9 GB/s** parallel streaming and **3.15M ops/s** sessions — zero CGo, zero third-party modules.

## Quick Start

```bash
go get github.com/cdbp-manager/klariiq-pqc@v1.3.0
```

### 1. Per-Message Binary Envelope (`Sealer` / `Opener`)

```go
// Default: NIST FIPS 203 ML-KEM-1024
priv, pub, _ := pqc.GenerateKeyPair()

// Optional: Korean KpqC (SuiteSMAUGT5, SuiteNTRUPlus1152, etc.)
// priv, pub, _ := pqc.GenerateKeyPairWithSuite(pqc.SuiteSMAUGT5)

sealer, _ := pqc.NewSealer(pub)   // auto-detects suite; lock-free across goroutines
opener, _ := pqc.NewOpener(priv)

wire, _ := sealer.SealBinary([]byte("Confidential payload"), []byte("doc:2026-001"))
plaintext, _ := opener.OpenBinary(wire, []byte("doc:2026-001"))
```

### 2. Amortized Hybrid PQC `Session` (3.15M ops/s · 24 B overhead)

```go
handshake, tx, _ := sealer.NewSession([]byte("tenant:alpha"))
defer tx.Close()

rx, _ := opener.OpenSession(handshake, []byte("tenant:alpha"))
defer rx.Close()

var wireBuf, plainBuf []byte
wireBuf, _ = tx.EncryptAppend(wireBuf[:0], []byte("record-payload"), []byte("row:1"))
plainBuf, _ = rx.DecryptAppend(plainBuf[:0], wireBuf, []byte("row:1"))
```

### 3. Multi-Core Parallel Streaming (`18.9 GB/s` · O(1) RAM single-core compatible)

```go
// workers=0 uses all CPU cores (~18.6 GB/s); workers=1 uses <10 KiB RAM (~6.1 GB/s)
_, _ = sealer.SealStreamParallel(dstFile, srcFile, []byte("file:backup.tar"), 0)
_, _ = opener.OpenStreamParallel(outFile, encFile, []byte("file:backup.tar"), 0)
```

### 4. Standalone KpqC Subpackages

```go
import (
    "github.com/cdbp-manager/klariiq-pqc/kpqc/smaugt"
    "github.com/cdbp-manager/klariiq-pqc/kpqc/ntruplus"
)

dk, ek, _ := smaugt.GenerateKey(smaugt.SMAUGT5)
ss1, ct := ek.Encapsulate()
ss2, _ := dk.Decapsulate(ct)
```

## Supported Suites (Crypto-Agility)

Switch post-quantum algorithms with a single parameter — all suites share identical Hybrid `X25519 + PQ-KEM + HKDF-SHA256 + AES-256-GCM` framing with cross-suite domain separation.

| Suite (`KEMSuite`) | Standard | Security Level | Ciphertext | Verification |
| :--- | :--- | :--- | ---: | :--- |
| **`ML-KEM-1024`** *(default)* | NIST FIPS 203 | Category 5 (256-bit) | 1,568 B | Go stdlib `crypto/mlkem` |
| **`SMAUG-T5`** (`T1`/`T3`) | Korean KpqC v1.1.1 (2025) | Category 5 (256-bit) | 1,376 B | 300/300 official KATs PASS |
| **`NTRU+1152`** (`768`/`864`) | Korean KpqC (2025) | Category 5 (256-bit) | 1,728 B | 300/300 official KATs PASS |

> **Audit & Compliance Note**: This library has not yet undergone a formal third-party cryptographic audit. `ML-KEM-1024` delegates directly to Go's constant-time `crypto/mlkem` standard library, and `kpqc/smaugt` + `kpqc/ntruplus` are verified bit-for-bit against all 600 official KpqC KAT vectors. Formal KCMVP module validation for regulated Korean government deployments remains a separate lab process.

## Performance Benchmarks

![KLARiiQ Hybrid PQC Performance Benchmarks](assets/benchmark.svg)

Measured on Apple M3 Max (`go1.25.0`, `darwin/arm64`) with full **X25519 + Post-Quantum KEM + HKDF-SHA256 + AES-256-GCM** enabled. Pure-Go `SMAUG-T5` uses exact-arithmetic `P = 8,380,417` NTT acceleration (`18.3 µs` Encaps, 7.3× faster than Toom-Cook). Full raw outputs are in [BENCHMARKS.md](BENCHMARKS.md).

| Workload | Latency / op | Throughput | Heap / op | Allocs / op |
| :--- | ---: | ---: | ---: | ---: |
| `Sealer + Opener` (4 KiB, Binary, 1C, `ML-KEM-1024`) | 213.2 µs | ~4,691 ops/s | 9.1 KiB | 21 |
| `Sealer + Opener` (4 KiB, Binary, 14C, `SMAUG-T5`) | **15.4 µs** | **~64,910 full KEM+AEAD/s** | **8.7 KiB** | 21 |
| `Sealer + Opener` (4 KiB, Binary, 14C, `NTRU+1152`) | **17.1 µs** | **~58,558 full KEM+AEAD/s** | 9.2 KiB | 21 |
| **`Session` Enc+Dec (4 KiB, 14C, Any Suite)** | **318 ns** | **~3.15M ops/s (12.89 GB/s)** | **672 B** | **4** |
| **`SealStreamParallel` / `OpenStreamParallel` (16 MiB, 14C)** | **0.88–0.92 ms** | **18.32–18.97 GB/s** | 88–95 KiB | ~835 |

## Cryptographic Construction

| Layer | Algorithm | Reference |
| :--- | :--- | :--- |
| Classical Key Exchange | **X25519** (ephemeral per envelope / session / stream) | RFC 7748 |
| Post-Quantum KEM | **ML-KEM-1024** · **SMAUG-T1/3/5** · **NTRU+768/864/1152** | NIST FIPS 203 · KpqC (2025) |
| KEM Combiner | **HKDF-SHA256** (`X25519_ss \|\| PQ_ss`, bound to `key_id`, `suite`, `epk`, `pk`) | RFC 5869 · PKC 2018 |
| Authenticated Encryption | **AES-256-GCM** (96-bit nonce, STREAM 64 KiB chunked AEAD) | NIST SP 800-38D · CRYPTO 2015 |

Key properties:
- **Hybrid Guarantee**: Confidentiality holds if either X25519 or the chosen PQ-KEM remains unbroken.
- **Wire Compatibility**: `ML-KEM-1024` keeps the v1 header (`KPQC\x01...`); KpqC suites use the self-describing v2 agile header (`KPQC\x02...`).
- **Stream Integrity**: Every 64 KiB chunk binds the header, caller AAD, 64-bit chunk index, and final-chunk flag — preventing reordering, dropping, duplication, or truncation.
- **Lock-Free & Zeroized**: Safe for concurrent goroutine use with zero locks; ephemeral secrets are wiped with `clear()`.

## CLI Usage

```bash
# Homebrew (macOS & Linux) or go install
brew install cdbp-manager/tap/klariiq-pqc
# or: go install github.com/cdbp-manager/klariiq-pqc/cmd/klariiq-pqc@v1.3.1

# Generate keys (ml-kem-1024 | smaug-t1/3/5 | ntru+768/864/1152)
klariiq-pqc keygen -kem ml-kem-1024 -priv pqc_priv.json -pub pqc_pub.json
klariiq-pqc keygen -kem smaug-t5    -priv smaug_priv.json -pub smaug_pub.json

# JSON envelope (auto-detects suite from key file)
echo "Hello Quantum-Safe World" | klariiq-pqc seal -pub smaug_pub.json -aad "demo" -out secret.pqc.json
klariiq-pqc open -priv smaug_priv.json -aad "demo" -in secret.pqc.json

# Multi-core parallel binary stream (up to 18.9 GB/s)
klariiq-pqc seal-stream -pub pqc_pub.json -aad "file-v1" -in archive.tar -out archive.tar.kpqc
klariiq-pqc open-stream -priv pqc_priv.json -aad "file-v1" -in archive.tar.kpqc -out restored.tar
```

## Testing, KAT Verification & Fuzzing

```bash
# Race tests + embedded official KpqC KAT count=0 verification
go test -race -v ./...

# Full 600-vector official KpqC KAT verification (optional, point to official .rsp files)
NTRUPLUS_KAT_DIR=/path/to/ntruplus/KAT SMAUGT_KAT_DIR=/path/to/SMAUG-T-1.1.1/kat go test -v ./kpqc/...

# Fuzz binary wire parsers (must never panic on malformed input)
go test -fuzz=FuzzOpenBinaryAndStream -fuzztime=10s .

# Benchmarks
go test -run='^$' -bench=. -benchmem -benchtime=1s ./...
```

## Related Projects

- **[`klariiq-probe`](https://github.com/cdbp-manager/klariiq-probe)** — Zero-dependency Go Post-Quantum TLS (`X25519MLKEM768`), 47-day cert lifespan & CycloneDX 1.6 CBOM scanner.
- **KLARiiQ Post-Quantum Security Suite**: https://klariiq.com

## Security & License

- Report vulnerabilities privately via [SECURITY.md](SECURITY.md) · Third-party spec attributions: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) · Contributions: [CONTRIBUTING.md](CONTRIBUTING.md)
- Licensed under [Apache License 2.0](LICENSE) — Copyright © 2026-2027 CODEBPLAT Inc.
