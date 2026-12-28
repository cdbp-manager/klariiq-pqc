# Performance Benchmarks (`klariiq-pqc v1.3.0`)

![KLARiiQ Hybrid PQC Performance Benchmarks](assets/benchmark.svg)

All benchmarks were executed using Go's standard benchmarking suite without `-race` (`go test -run='^$' -bench=. -benchmem -benchtime=1s ./...`) with full **X25519 + Post-Quantum KEM + HKDF-SHA256 + AES-256-GCM** security enabled and **zero external dependencies**.

## Test Environment

- **CPU**: Apple M3 Max (14 cores, `darwin/arm64`, ARMv8 AES hardware acceleration)
- **Go**: `go1.25.0` (standard library `crypto/mlkem`, `crypto/ecdh`, `crypto/sha3`, `crypto/aes`, `crypto/cipher`)
- **External Dependencies**: `0`

---

## 1. Hybrid Envelope, Session & Stream Benchmarks (`v1.3.0`)

| Workload | Latency / op | Throughput | Heap / op | Allocs / op | Notes |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `Legacy Seal + Open` (4 KiB, JSON, 1C, ML-KEM-1024) | 307.3 µs | ~3,254 ops/s | 64.9 KiB | 55 | v1.0.0 baseline |
| `Sealer + Opener` (4 KiB, Binary, 1C, ML-KEM-1024) | 210.7 µs | ~4,746 ops/s | **9.1 KiB** | **21** | NIST FIPS 203 Cat 5 |
| **`Sealer + Opener` (4 KiB, Binary, 1C, KpqC NTRU+1152)** | **149.8 µs** | **~6,675 ops/s** | **9.2 KiB** | **21** | **40% faster than ML-KEM-1024** |
| **`Sealer + Opener` (4 KiB, Binary, 14C, KpqC NTRU+1152)** | **17.8 µs** | **~56,284 ops/s** | **9.2 KiB** | **21** | Korean KpqC Cat 5 |
| `Sealer + Opener` (4 KiB, Binary, 1C, KpqC SMAUG-T5) | 376.3 µs | ~2,657 ops/s | **8.7 KiB** | **21** | Korean KpqC v1.1.1 Cat 5 |
| `Sealer + Opener` (4 KiB, Binary, 14C, KpqC SMAUG-T5) | 39.3 µs | ~25,426 ops/s | **8.7 KiB** | **21** | Korean KpqC v1.1.1 Cat 5 |
| **`Session` Enc+Dec (4 KiB, 14C, Any Suite)** | **317.7 ns** | **~3,147,623 ops/s (12.89 GB/s)** | **672 B** | **4** | 24B per-msg overhead |
| `SealStream` (16 MiB file, 1C, Any Suite) | 2.73 ms | **6.15 GB/s** (`6,153 MB/s`) | **7.9 KiB** | **16** | O(1) RAM (<10 KiB) |
| **`SealStreamParallel` (16 MiB file, 14C, Any Suite)** | **0.92 ms** | **18.32 GB/s** (`18,321 MB/s`) | 93.2 KiB | 838 | 10 GB in ~0.55s |
| **`OpenStreamParallel` (16 MiB file, 14C, Any Suite)** | **0.88 ms** | **18.97 GB/s** (`18,967 MB/s`) | 86.8 KiB | 833 | 10 GB in ~0.53s |

---

## 2. Pure-Go KpqC Primitive Benchmarks (Category 5, Zero Dependencies)

| Primitive | Operation | Latency / op | Heap / op | Allocs / op | Official KAT Verification |
| :--- | :--- | ---: | ---: | ---: | :--- |
| **`kpqc/ntruplus` (NTRU+1152)** | `KeyGen` | **60.8 µs** | 13.2 KiB | 5 | 100/100 official KATs PASS |
| **`kpqc/ntruplus` (NTRU+1152)** | `Encaps` | **22.3 µs** | 1.9 KiB | 3 | 100/100 official KATs PASS |
| **`kpqc/ntruplus` (NTRU+1152)** | `Decaps` | **32.2 µs** | **32 B** | **1** | 100/100 official KATs PASS |
| **`kpqc/smaugt` (SMAUG-T5)** | `KeyGen` | **120.1 µs** | 16.2 KiB | 6 | 100/100 official KATs PASS |
| **`kpqc/smaugt` (SMAUG-T5)** | `Encaps` | **130.6 µs** | 1.4 KiB | 3 | 100/100 official KATs PASS |
| **`kpqc/smaugt` (SMAUG-T5)** | `Decaps` | **152.0 µs** | **32 B** | **1** | 100/100 official KATs PASS |

*(All 6 parameter sets — `NTRU+768`, `NTRU+864`, `NTRU+1152`, `SMAUG-T1`, `SMAUG-T3`, `SMAUG-T5` — passed 100/100 official NIST-format KAT vectors each = **600/600 bit-for-bit verified**.)*

---

## Raw Output

```text
goos: darwin
goarch: arm64
pkg: github.com/cdbp-manager/klariiq-pqc
cpu: Apple M3 Max
BenchmarkSessionParallel4KB-14                      3990063       317.7 ns/op   12893.11 MB/s     672 B/op     4 allocs/op
BenchmarkStream16MB_Seal-14                             436   2726731 ns/op      6152.87 MB/s    8040 B/op    16 allocs/op
BenchmarkStream16MB_SealParallel-14                    1275    915720 ns/op     18321.35 MB/s   95405 B/op   838 allocs/op
BenchmarkStream16MB_OpenParallel-14                    1347    884558 ns/op     18966.78 MB/s   88923 B/op   833 allocs/op
BenchmarkSuitesBinary4KB/ML-KEM-1024/1Core-14          5778    210711 ns/op                      9121 B/op    21 allocs/op
BenchmarkSuitesBinary4KB/ML-KEM-1024/Parallel-14      47434     31508 ns/op                      9123 B/op    21 allocs/op
BenchmarkSuitesBinary4KB/NTRU+1152/1Core-14            7850    149819 ns/op                      9201 B/op    21 allocs/op
BenchmarkSuitesBinary4KB/NTRU+1152/Parallel-14        64726     17767 ns/op                      9202 B/op    21 allocs/op
BenchmarkSuitesBinary4KB/SMAUG-T5/1Core-14             3120    376309 ns/op                      8707 B/op    21 allocs/op
BenchmarkSuitesBinary4KB/SMAUG-T5/Parallel-14         31131     39330 ns/op                      8708 B/op    21 allocs/op

pkg: github.com/cdbp-manager/klariiq-pqc/kpqc/ntruplus
BenchmarkNTRUPlus1152/KeyGen-14                       19572     60780 ns/op                     13472 B/op     5 allocs/op
BenchmarkNTRUPlus1152/Encaps-14                       53136     22310 ns/op                      1968 B/op     3 allocs/op
BenchmarkNTRUPlus1152/Decaps-14                       37083     32241 ns/op                        32 B/op     1 allocs/op

pkg: github.com/cdbp-manager/klariiq-pqc/kpqc/smaugt
BenchmarkSMAUGT5/KeyGen-14                            10051    120094 ns/op                     16576 B/op     6 allocs/op
BenchmarkSMAUGT5/Encaps-14                             9121    130644 ns/op                      1472 B/op     3 allocs/op
BenchmarkSMAUGT5/Decaps-14                             7868    151954 ns/op                        32 B/op     1 allocs/op
```

## Reproducing Locally

```bash
go test -race -v ./...
go test -run='^$' -bench=. -benchmem -benchtime=1s ./...
```
