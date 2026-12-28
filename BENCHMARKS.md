# Performance Benchmarks (`klariiq-pqc` — `feature/kpqc`)

![KLARiiQ Hybrid PQC Performance Benchmarks](assets/benchmark.svg)

All benchmarks were executed using Go's standard benchmarking suite without `-race` (`go test -run='^$' -bench=. -benchmem ./...`) with full **X25519 + Post-Quantum KEM + HKDF-SHA256 + AES-256-GCM** security enabled and **zero external dependencies**.

## Test Environment

- **CPU**: Apple M3 Max (14 cores, `darwin/arm64`, ARMv8 AES hardware acceleration)
- **Go**: `go1.25.0` (standard library `crypto/mlkem`, `crypto/ecdh`, `crypto/sha3`, `crypto/aes`, `crypto/cipher`)
- **External Dependencies**: `0`

---

## 1. Hybrid Envelope, Session & Stream Benchmarks

| Workload | Latency / op | Throughput | Heap / op | Allocs / op | Notes |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `Legacy Seal + Open` (4 KiB, JSON, 1C, ML-KEM-1024) | 307.3 µs | ~3,254 ops/s | 64.9 KiB | 55 | v1.0.0 baseline |
| `Sealer + Opener` (4 KiB, Binary, 1C, ML-KEM-1024) | 213.2 µs | ~4,691 ops/s | **9.1 KiB** | **21** | NIST FIPS 203 Cat 5 |
| `Sealer + Opener` (4 KiB, Binary, 14C, ML-KEM-1024) | 22.7 µs | ~44,121 ops/s | **9.1 KiB** | **21** | NIST FIPS 203 Cat 5 |
| **`Sealer + Opener` (4 KiB, Binary, 1C, KpqC SMAUG-T5)** | **137.6 µs** | **~7,268 ops/s** | **8.7 KiB** | **21** | **1.55× faster than ML-KEM-1024** |
| **`Sealer + Opener` (4 KiB, Binary, 14C, KpqC SMAUG-T5)** | **15.4 µs** | **~64,910 ops/s** | **8.7 KiB** | **21** | **Exact `P=8,380,417` NTT** |
| **`Sealer + Opener` (4 KiB, Binary, 1C, KpqC NTRU+1152)** | **145.1 µs** | **~6,892 ops/s** | **9.2 KiB** | **21** | **1.47× faster than ML-KEM-1024** |
| **`Sealer + Opener` (4 KiB, Binary, 14C, KpqC NTRU+1152)** | **17.1 µs** | **~58,558 ops/s** | **9.2 KiB** | **21** | Korean KpqC Cat 5 |
| **`Session` Enc+Dec (4 KiB, 14C, Any Suite)** | **317.7 ns** | **~3,147,623 ops/s (12.89 GB/s)** | **672 B** | **4** | 24B per-msg overhead |
| `SealStream` (16 MiB file, 1C, Any Suite) | 2.73 ms | **6.15 GB/s** (`6,153 MB/s`) | **7.9 KiB** | **16** | O(1) RAM (<10 KiB) |
| **`SealStreamParallel` / `OpenStreamParallel` (16 MiB, 14C)** | **0.88–0.92 ms** | **18.32–18.97 GB/s** | 88–95 KiB | ~835 | 10 GB in ~0.53s |

---

## 2. Pure-Go KpqC Primitive Benchmarks (Category 5, Zero Dependencies)

| Primitive | Operation | Before (Ref Port) | After (Optimized Pure Go) | Speedup | Heap / Allocs | Official KATs |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| **`kpqc/smaugt` (SMAUG-T5)** | `KeyGen` | 127.7 µs | **59.9 µs** | **2.13×** | 29.3 KiB / 6 | 100/100 PASS |
| **`kpqc/smaugt` (SMAUG-T5)** | `Encaps` | 133.5 µs | **18.3 µs** | **7.31×** | 1.4 KiB / 3 | 100/100 PASS |
| **`kpqc/smaugt` (SMAUG-T5)** | `Decaps` | 161.1 µs | **35.9 µs** | **4.49×** | **32 B / 1** | 100/100 PASS |
| **`kpqc/ntruplus` (NTRU+1152)** | `KeyGen` | 64.0 µs | **60.9 µs** | **1.05×** | 13.2 KiB / 5 | 100/100 PASS |
| **`kpqc/ntruplus` (NTRU+1152)** | `Encaps` | 24.5 µs | **22.0 µs** | **1.11×** | 1.9 KiB / 3 | 100/100 PASS |
| **`kpqc/ntruplus` (NTRU+1152)** | `Decaps` | 36.8 µs | **32.3 µs** | **1.14×** | **32 B / 1** | 100/100 PASS |

*(All 6 parameter sets — `SMAUG-T1/T3/T5` and `NTRU+768/864/1152` — passed 100/100 official NIST-format KAT vectors each = **600/600 bit-for-bit verified**. Zero-allocation `EncapsulateTo` / `DecapsulateTo` and `DecapsulationKey.Close()` memory zeroization are also provided.)*

---

## Key Pure-Go Optimization Techniques

1. **Exact-Arithmetic NTT for `SMAUG-T` (`P = 8,380,417`)**: Replaced Toom-Cook 4-way + Karatsuba polynomial multiplication with a constant-time 256-point NTT over the FIPS 204 prime `P = 8,380,417` and pre-computed `NTT(A^T)`, `NTT(b)`, `NTT(s)` once on key load. Because every exact integer inner product coefficient satisfies `|c| <= 1,048,576 < P/2 = 4,190,208`, centered reduction mod `P` recovers the exact integer with zero wraparound — matching Toom-Cook mod `2^16` **100% bit-for-bit across all 300 official KAT vectors** while slashing `SMAUG-T5` Encaps from **`133.5 µs → 18.3 µs` (7.3× faster)**.
2. **Bounds-Check Elimination (BCE) & Fixed-Array Pointers in `NTRU+`**: Eliminated inner-loop slice bounds checks in `polyNTT`, `polyInvNTT`, `polyBaseMul`, `polyBaseInv`, `polyToBytes`, and `polyCBD1`, with `int32` intermediate butterfly registers.
3. **Zero-Allocation APIs & Explicit Key Zeroization**: Added `EncapsulateTo` / `DecapsulateTo` and `DecapsulationKey.Close()` wiping all secret polynomials and key bytes via `clear()`.

---

## Raw Output

```text
goos: darwin
goarch: arm64
pkg: github.com/cdbp-manager/klariiq-pqc
cpu: Apple M3 Max
BenchmarkSuitesBinary4KB/ML-KEM-1024/1Core-14          5646    213176 ns/op     9121 B/op    21 allocs/op
BenchmarkSuitesBinary4KB/ML-KEM-1024/Parallel-14      53034     22665 ns/op     9123 B/op    21 allocs/op
BenchmarkSuitesBinary4KB/NTRU+1152/1Core-14            7938    145091 ns/op     9201 B/op    21 allocs/op
BenchmarkSuitesBinary4KB/NTRU+1152/Parallel-14        71448     17077 ns/op     9202 B/op    21 allocs/op
BenchmarkSuitesBinary4KB/SMAUG-T5/1Core-14             8631    137590 ns/op     8705 B/op    21 allocs/op
BenchmarkSuitesBinary4KB/SMAUG-T5/Parallel-14         78468     15406 ns/op     8706 B/op    21 allocs/op

pkg: github.com/cdbp-manager/klariiq-pqc/kpqc/ntruplus
BenchmarkNTRUPlus1152/KeyGen-14                       19350     60939 ns/op    13472 B/op     5 allocs/op
BenchmarkNTRUPlus1152/Encaps-14                       54270     22025 ns/op     1968 B/op     3 allocs/op
BenchmarkNTRUPlus1152/Decaps-14                       37263     32332 ns/op       32 B/op     1 allocs/op

pkg: github.com/cdbp-manager/klariiq-pqc/kpqc/smaugt
BenchmarkSMAUGT5/KeyGen-14                            20455     59884 ns/op    30016 B/op     6 allocs/op
BenchmarkSMAUGT5/Encaps-14                            66645     18259 ns/op     1472 B/op     3 allocs/op
BenchmarkSMAUGT5/Decaps-14                            40292     35895 ns/op       32 B/op     1 allocs/op
```
