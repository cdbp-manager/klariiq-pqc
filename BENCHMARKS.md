# Performance Benchmarks (`klariiq-pqc v1.2.0`)

![KLARiiQ Hybrid PQC v1.2.0 Performance Benchmarks](assets/benchmark.svg)

All benchmarks were executed using Go's standard benchmarking suite without `-race` (`go test -run='^$' -bench=. -benchmem -benchtime=1s ./...`) with full **X25519 + NIST FIPS 203 ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM** security enabled.

## Test Environment

- **CPU**: Apple M3 Max (14 cores, `darwin/arm64`, ARMv8 AES hardware acceleration)
- **Go**: `go1.25.0` (standard library `crypto/mlkem`, `crypto/ecdh`, `crypto/aes`, `crypto/cipher`)
- **External Dependencies**: `0`

---

## Summary Results (v1.0.0 → v1.2.0)

| Workload | Latency / op | Throughput | Heap / op | Allocs / op | Improvement vs v1.0.0 |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `Legacy Seal + Open` (4 KiB, JSON, 1C) | 307.3 µs | ~3,254 ops/s | 64.9 KiB | 55 | Baseline |
| `Sealer + Opener` (4 KiB, Binary, 1C) | 208.0 µs | ~4,809 ops/s | **9.1 KiB** | **21** | **1.48× faster · -86% heap · -62% allocs** |
| `Sealer + Opener` (4 KiB, Binary, 14C) | **22.7 µs** | **~43,985 full KEM+AEAD/s** | 9.1 KiB | 21 | **13.5× faster** |
| **`Session` Enc+Dec (4 KiB, 1C)** | **1.52 µs** | **~656,598 ops/s (2.69 GB/s)** | **672 B** | **4** | **202× faster · -99% heap** |
| **`Session` Enc+Dec (4 KiB, 14C)** | **321 ns** | **~3,114,295 ops/s (12.76 GB/s)** | **672 B** | **4** | **957× faster** |
| `SealStream` (16 MiB file, 1C) | 2.80 ms | **5.99 GB/s** (`5,993 MB/s`) | **7.8 KiB** | **16** | O(1) RAM (<10 KiB) |
| **`SealStreamParallel` (16 MiB file, 14C)** | **0.90 ms** | **18.57 GB/s** (`18,571 MB/s`) | 91.9 KiB | 838 | **10 GB encrypted in ~0.54s** |
| **`OpenStreamParallel` (16 MiB file, 14C)** | **0.89 ms** | **18.94 GB/s** (`18,942 MB/s`) | 85.8 KiB | 834 | **10 GB decrypted in ~0.53s** |

---

## Raw Output

```text
goos: darwin
goarch: arm64
pkg: github.com/cdbp-manager/klariiq-pqc
cpu: Apple M3 Max
BenchmarkLegacySealOpen4KB-14                    3902     307270 ns/op                   64929 B/op     55 allocs/op
BenchmarkSealerOpenerBinary4KB-14                5712     207952 ns/op                    9120 B/op     21 allocs/op
BenchmarkSealerOpenerBinaryParallel4KB-14       53781      22735 ns/op                    9123 B/op     21 allocs/op
BenchmarkSessionEncryptDecrypt4KB-14           778914       1523 ns/op    2689.74 MB/s     672 B/op      4 allocs/op
BenchmarkSessionParallel4KB-14                3768850      321.1 ns/op   12755.86 MB/s     672 B/op      4 allocs/op
BenchmarkStream16MB_Seal-14                       424    2799458 ns/op    5993.02 MB/s    7794 B/op     16 allocs/op
BenchmarkStream16MB_SealParallel-14              1309     903431 ns/op   18570.56 MB/s   91858 B/op    838 allocs/op
BenchmarkStream16MB_OpenParallel-14              1339     885699 ns/op   18942.34 MB/s   85783 B/op    834 allocs/op
PASS
```

---

## Optimization Breakdown (`v1.2.0`)

1. **Zero-Allocation Stack HKDF-SHA256 & Stack AAD**: Replaced `hmac.New` / heap `fullAAD` with RFC 2104 stack-only HMAC-SHA256 (verified bit-for-bit against Go stdlib `crypto/hmac`) and stack AAD buffers — slashing per-envelope allocations from **55 → 21 allocs** and **64.9 KiB → 9.1 KiB (-86%)**.
2. **Multi-Core Pipelined Streaming (`SealStreamParallel` / `OpenStreamParallel`)**: Encrypts/decrypts independent 64 KiB AEAD frames concurrently across CPU cores while emitting frames strictly in sequence `0, 1, 2, ...`, reaching **18.57–18.94 GB/s** with **100% wire compatibility** with single-core `SealStream`/`OpenStream`.
3. **Hybrid PQC `Session` API (TLS 1.3 / WireGuard Record Model)**: Amortizes one authenticated `X25519 + ML-KEM-1024` handshake across up to `2^32` messages using monotonic atomic counter-XOR nonces (zero CSPRNG syscalls per message, 24-byte overhead), achieving **3.11M ops/sec (`12.76 GB/s`, `321 ns/op`)**.
4. **Strict Cryptographic Guarantees Preserved**: Full NIST Category 5 ML-KEM-1024 + X25519 + AES-256-GCM, `clear()` memory zeroization, and complete `-race` concurrency verification.

## Reproducing Locally

```bash
go test -race -v ./...
go test -run='^$' -bench=. -benchmem -benchtime=1s ./...
```
