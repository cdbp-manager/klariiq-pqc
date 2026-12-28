# KLARiiQ Hybrid PQC (`klariiq-pqc`)

[![Go 1.24+](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go)](https://go.dev/)
[![FIPS 203 ML-KEM-1024](https://img.shields.io/badge/NIST-FIPS%20203%20ML--KEM--1024-2C323C)](https://csrc.nist.gov/pubs/fips/203/final)
[![Streaming 5.9 GB/s](https://img.shields.io/badge/Streaming-5.9%20GB%2Fs%20O(1)%20RAM-E0002B)](BENCHMARKS.md)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-2C323C)](LICENSE)

Zero-dependency, high-throughput Go library and CLI for **Hybrid Post-Quantum Envelope & Stream Encryption**, developed and open-sourced by **CodeBPlat Inc. (KLARiiQ)** for transparent cryptographic verification.

> **한국어 안내**: 주식회사 코드비플랫(KLARiiQ)이 투명한 보안 검증을 위해 오픈소스로 공개하는 **외부 의존성 제로(Go 표준 라이브러리 100%) 초고성능 하이브리드 양자내성암호(PQC) 봉투·스트리밍 암호화 라이브러리 및 CLI**입니다.

---

## Performance Benchmarks (실측 성능)

![KLARiiQ Hybrid PQC v1.1.0 Performance Benchmarks](assets/benchmark.svg)

Measured on Apple M3 Max (`go1.25.0`, `darwin/arm64`, full **X25519 + NIST FIPS 203 ML-KEM-1024 + AES-256-GCM**, zero external dependencies). See [BENCHMARKS.md](BENCHMARKS.md) for raw output and reproduction steps.

| Workload | Latency / op | Throughput | Heap / op | Allocs / op |
| :--- | ---: | ---: | ---: | ---: |
| `Legacy Seal + Open` (4 KiB, JSON) | 323.3 µs | ~3,093 ops/s | 67.3 KiB | 85 |
| `Sealer + Opener` (4 KiB, JSON) | 226.5 µs | ~4,415 ops/s | 40.4 KiB (-40%) | 67 |
| `Sealer + Opener` (4 KiB, Binary) | 220.3 µs | ~4,539 ops/s | **11.0 KiB (-84%)** | 53 |
| **`Sealer + Opener` Parallel (4 KiB, Binary, 14C)** | **25.5 µs** | **~39,153 Seal+Open/s** | 11.0 KiB | 53 |
| **`SealStream` (16 MiB file, 64 KiB chunks)** | 2.97 ms | **5.66 GB/s** (`5,657 MB/s`) | **8.8 KiB (O(1) RAM)** | **32** |
| **`OpenStream` (16 MiB file, 64 KiB chunks)** | 2.82 ms | **5.95 GB/s** (`5,949 MB/s`) | **6.3 KiB (O(1) RAM)** | **28** |

---

## Cryptographic Construction (암호 설계)

| Component | Algorithm | Standard |
| :--- | :--- | :--- |
| Classical Key Exchange | **X25519** (ephemeral per envelope / stream) | RFC 7748 |
| Post-Quantum KEM | **ML-KEM-1024** (NIST Security Category 5) | NIST FIPS 203 (`crypto/mlkem`) |
| Key Derivation (KEM Combiner) | **HKDF-SHA256** (`X25519_ss \|\| MLKEM_ss`, bound to `key_id`, `epk`, `pk`) | RFC 5869 |
| Authenticated Encryption | **AES-256-GCM** (random 96-bit nonce, AAD-bound, hardware AES-NI / ARMv8) | NIST SP 800-38D |

### Security Properties
- **Hybrid Guarantee (하이브리드 이중 안전성)**: Confidentiality holds as long as **either** classical X25519 **or** post-quantum ML-KEM-1024 remains unbroken.
- **Harvest Now, Decrypt Later (HNDL) Protection**: Defends stored data, wrapped DEKs, and multi-gigabyte file transfers against future cryptographically relevant quantum computers.
- **Stream Integrity**: `SealStream` / `OpenStream` binds the full binary header, caller AAD, 64-bit chunk index, and final-chunk flag into every 64 KiB AES-256-GCM tag — cryptographically preventing chunk reordering, dropping, duplication, trailing bytes, or premature truncation.
- **Lock-Free & Zeroized**: `Sealer` and `Opener` are safe for concurrent goroutine use with zero locks, and immediately wipe ephemeral shared secrets and derived keys with `clear()`.
- **Zero Third-Party Dependencies**: 100% audited Go standard library.

---

## Quick Start (Go Library)

```bash
go get github.com/cdbp-manager/klariiq-pqc@v1.1.0
```

### High-Throughput Reusable `Sealer` / `Opener` (Binary & JSON)

```go
package main

import (
	"fmt"
	pqc "github.com/cdbp-manager/klariiq-pqc"
)

func main() {
	priv, pub, err := pqc.GenerateKeyPair()
	if err != nil {
		panic(err)
	}

	// Pre-parse once; share lock-free across unlimited goroutines
	sealer, err := pqc.NewSealer(pub)
	if err != nil {
		panic(err)
	}
	opener, err := pqc.NewOpener(priv)
	if err != nil {
		panic(err)
	}

	aad := []byte("record-id:2026-001")
	wire, err := sealer.SealBinary([]byte("Confidential payload"), aad)
	if err != nil {
		panic(err)
	}

	plaintext, err := opener.OpenBinary(wire, aad)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(plaintext))
}
```

### Multi-Gigabyte O(1)-Memory Streaming (`SealStream` / `OpenStream`)

```go
// Encrypts multi-GB files at ~5.6 GB/s with constant O(1) memory (~8 KiB heap)
if _, err := sealer.SealStream(dstFile, srcFile, []byte("file:backup.tar")); err != nil {
	panic(err)
}
if _, err := opener.OpenStream(outFile, encFile, []byte("file:backup.tar")); err != nil {
	panic(err)
}
```

## Quick Start (CLI)

```bash
# Build
go build -o klariiq-pqc ./cmd/klariiq-pqc

# 1. Generate X25519 + ML-KEM-1024 keypair
./klariiq-pqc keygen -priv pqc_priv.json -pub pqc_pub.json

# 2. JSON Envelope (small payloads / configs / wrapped keys)
echo "Hello Quantum-Safe World" | ./klariiq-pqc seal -pub pqc_pub.json -aad "demo" -out secret.pqc.json
./klariiq-pqc open -priv pqc_priv.json -aad "demo" -in secret.pqc.json

# 3. High-Speed Binary Stream (large files, ~5.6+ GB/s, O(1) RAM)
./klariiq-pqc seal-stream -pub pqc_pub.json -aad "file-v1" -in archive.tar -out archive.tar.kpqc
./klariiq-pqc open-stream -priv pqc_priv.json -aad "file-v1" -in archive.tar.kpqc -out restored.tar
```

---

## Testing & Benchmarks

```bash
go test -race -v ./...
go test -run='^$' -bench=. -benchmem -benchtime=1s ./...
```

## Security Policy & Contact

- Please report security vulnerabilities privately via [SECURITY.md](SECURITY.md).
- Learn more about **KLARiiQ Transfer** (Enterprise Post-Quantum MFT & VDI File Transfer): https://klariiq.com

## License

Apache License 2.0 — Copyright © 2026 CodeBPlat Inc. (주식회사 코드비플랫).
