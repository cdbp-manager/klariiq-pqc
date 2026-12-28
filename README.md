# KLARiiQ Hybrid PQC (`klariiq-pqc`)

**English** | [한국어](README.ko.md)

[![Go 1.24+](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go)](https://go.dev/)
[![FIPS 203 ML-KEM-1024](https://img.shields.io/badge/NIST-FIPS%20203%20ML--KEM--1024-2C323C)](https://csrc.nist.gov/pubs/fips/203/final)
[![Parallel Stream 18.9 GB/s](https://img.shields.io/badge/Stream-18.9%20GB%2Fs-E0002B)](BENCHMARKS.md)
[![Session 3.1M ops/s](https://img.shields.io/badge/Session-3.1M%20ops%2Fs-2C323C)](BENCHMARKS.md)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-2C323C)](LICENSE)

Zero-dependency, ultra-high-throughput Go library and CLI for **Hybrid Post-Quantum Envelope, Session & Parallel Stream Encryption**, developed and open-sourced by **CODEBPLAT Inc. (KLARiiQ)** for transparent cryptographic verification.

---

## Performance Benchmarks

![KLARiiQ Hybrid PQC v1.2.0 Performance Benchmarks](assets/benchmark.svg)

Measured on Apple M3 Max (`go1.25.0`, `darwin/arm64`) with full **X25519 + NIST FIPS 203 ML-KEM-1024 + AES-256-GCM** enabled and zero external dependencies. See [BENCHMARKS.md](BENCHMARKS.md) for raw output and reproduction steps.

| Workload | Latency / op | Throughput | Heap / op | Allocs / op |
| :--- | ---: | ---: | ---: | ---: |
| `Legacy Seal + Open` (4 KiB, JSON, 1C) | 307.3 µs | ~3,254 ops/s | 64.9 KiB | 55 |
| `Sealer + Opener` (4 KiB, Binary, 1C) | 208.0 µs | ~4,809 ops/s | **9.1 KiB (-86%)** | **21 (-62%)** |
| `Sealer + Opener` (4 KiB, Binary, 14C) | **22.7 µs** | **~43,985 full KEM+AEAD/s** | 9.1 KiB | 21 |
| **`Session` Enc+Dec (4 KiB, 1C)** | **1.52 µs** | **~656,598 ops/s (2.69 GB/s)** | **672 B** | **4** |
| **`Session` Enc+Dec (4 KiB, 14C)** | **321 ns** | **~3,114,295 ops/s (12.76 GB/s)** | **672 B** | **4** |
| `SealStream` (16 MiB file, 1C) | 2.80 ms | **5.99 GB/s** (`5,993 MB/s`) | **7.8 KiB (O(1) RAM)** | **16** |
| **`SealStreamParallel` (16 MiB file, 14C)** | **0.90 ms** | **18.57 GB/s** (`18,571 MB/s`) | 91.9 KiB | 838 |
| **`OpenStreamParallel` (16 MiB file, 14C)** | **0.89 ms** | **18.94 GB/s** (`18,942 MB/s`) | 85.8 KiB | 834 |

### Real-World Takeaways
- **10 GB file in ~0.54 seconds**: Parallel streaming reaches **18.57–18.94 GB/s** (**5.99 GB/s** even on a single core with **7.8 KiB O(1) RAM**), outpacing 10GbE networks and NVMe storage by an order of magnitude so enabling Hybrid PQC adds virtually zero bottleneck.
- **3.11 million messages/sec (`321 ns/op`, `12.76 GB/s`)**: Amortized `Session` mode performs one authenticated `X25519 + ML-KEM-1024` handshake and secures up to `2^32` messages at **957× the speed** of per-message envelopes with only **24 bytes overhead**.
- **Zero-Alloc Stack HKDF & AAD**: Single-message binary envelopes use **86% less heap (`9.1 KiB`)** and **62% fewer allocations (`21`)** while delivering **~43,985 full Hybrid PQC Seal+Open ops/sec** across 14 cores.

---

## Cryptographic Construction

| Component | Algorithm | Standard |
| :--- | :--- | :--- |
| Classical Key Exchange | **X25519** (ephemeral per envelope / session / stream) | RFC 7748 |
| Post-Quantum KEM | **ML-KEM-1024** (NIST Security Category 5) | NIST FIPS 203 (`crypto/mlkem`) |
| Key Derivation (KEM Combiner) | **HKDF-SHA256** (`X25519_ss \|\| MLKEM_ss`, bound to `key_id`, `epk`, `pk`) | RFC 5869 |
| Authenticated Encryption | **AES-256-GCM** (96-bit nonce, AAD-bound, hardware AES-NI / ARMv8) | NIST SP 800-38D |

### Security Properties
- **Hybrid Guarantee**: Confidentiality holds as long as **either** classical X25519 **or** post-quantum ML-KEM-1024 remains unbroken.
- **Harvest Now, Decrypt Later (HNDL) Protection**: Defends stored data, wrapped DEKs, RPC sessions, and multi-gigabyte file transfers against future cryptographically relevant quantum computers.
- **Stream Integrity**: `SealStream` / `SealStreamParallel` / `OpenStream` / `OpenStreamParallel` share a 100% identical binary format and bind the full header, caller AAD, 64-bit chunk index, and final-chunk flag into every 64 KiB AES-256-GCM tag — preventing chunk reordering, dropping, duplication, trailing bytes, or premature truncation.
- **Lock-Free & Zeroized**: `Sealer`, `Opener`, and `Session` are safe for concurrent goroutine use with zero locks, and wipe ephemeral secrets/keys immediately with `clear()`.
- **Zero Third-Party Dependencies**: Built 100% on the audited Go standard library.

### Standards & Academic References
`klariiq-pqc` does **not** invent custom cryptography. Every building block follows peer-reviewed research and ratified international standards:
- **NIST FIPS 203 (ML-KEM, 2024)**: Module-Lattice-Based Key-Encapsulation Mechanism Standard (CRYSTALS-Kyber).
- **Hybrid KEM Combiner**: Giacon, Heuer, & Poettering (PKC 2018, *KEM Combiners*) and **IETF CFRG Hybrid KEMs / NIST SP 800-227** — binding ephemeral and static public keys with domain separation in HKDF-SHA256.
- **STREAM Chunked AEAD**: Hoang, Reyhanitabar, Rogaway, & Vizár (CRYPTO 2015, *Online Authenticated-Encryption*) — counter-XOR nonce + sequence/final-flag AAD binding preventing chunk reordering, dropping, and stream truncation in O(1) memory.
- **RFC 7748 (X25519)** · **RFC 5869 (HKDF)** · **NIST SP 800-38D (AES-GCM)** · Go standard library constant-time `crypto/mlkem`.

---

## Quick Start (Go Library)

```bash
go get github.com/cdbp-manager/klariiq-pqc@v1.2.0
```

### 1. Per-Message Binary Envelope (`Sealer` / `Opener`)

```go
priv, pub, _ := pqc.GenerateKeyPair()
sealer, _ := pqc.NewSealer(pub)   // pre-parsed once, lock-free across goroutines
opener, _ := pqc.NewOpener(priv)

wire, _ := sealer.SealBinary([]byte("Confidential payload"), []byte("doc:2026-001"))
plaintext, _ := opener.OpenBinary(wire, []byte("doc:2026-001"))
```

### 2. Ultra-Fast Hybrid PQC `Session` (3.1M ops/s · 24B overhead)

```go
handshake, tx, _ := sealer.NewSession([]byte("tenant:alpha"))
defer tx.Close()

rx, _ := opener.OpenSession(handshake, []byte("tenant:alpha"))
defer rx.Close()

var wireBuf, plainBuf []byte
wireBuf, _ = tx.EncryptAppend(wireBuf[:0], []byte("record-payload"), []byte("row:1"))
plainBuf, _ = rx.DecryptAppend(plainBuf[:0], wireBuf, []byte("row:1"))
```

### 3. Multi-Core Parallel Streaming (`18.9 GB/s` · 100% single-core compatible)

```go
// workers=0 uses all CPU cores (~18.6 GB/s); workers=1 uses O(1) <10 KiB RAM (~6.0 GB/s)
_, _ = sealer.SealStreamParallel(dstFile, srcFile, []byte("file:backup.tar"), 0)
_, _ = opener.OpenStreamParallel(outFile, encFile, []byte("file:backup.tar"), 0)
```

## Quick Start (CLI)

```bash
go build -o klariiq-pqc ./cmd/klariiq-pqc

# 1. Generate X25519 + ML-KEM-1024 keypair
./klariiq-pqc keygen -priv pqc_priv.json -pub pqc_pub.json

# 2. JSON Envelope (small payloads / configs / wrapped keys)
echo "Hello Quantum-Safe World" | ./klariiq-pqc seal -pub pqc_pub.json -aad "demo" -out secret.pqc.json
./klariiq-pqc open -priv pqc_priv.json -aad "demo" -in secret.pqc.json

# 3. Multi-Core Binary Stream (large files, up to 18.9 GB/s)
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

Apache License 2.0 — Copyright © 2026 CODEBPLAT Inc.
