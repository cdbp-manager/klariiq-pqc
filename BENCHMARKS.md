# Performance Benchmarks (`klariiq-pqc v1.1.0`)

![KLARiiQ Hybrid PQC v1.1.0 Performance Benchmarks](assets/benchmark.svg)

All benchmarks were executed using Go's standard benchmarking suite without `-race` (`go test -run='^$' -bench=. -benchmem -benchtime=1s ./...`) to measure production performance with full **X25519 + NIST FIPS 203 ML-KEM-1024 + HKDF-SHA256 + AES-256-GCM** security enabled.

## Test Environment

- **CPU**: Apple M3 Max (14 cores, `darwin/arm64`, ARMv8 AES hardware acceleration)
- **Go**: `go1.25.0` (standard library `crypto/mlkem`, `crypto/ecdh`, `crypto/aes`, `crypto/cipher`)
- **External Dependencies**: `0`

---

## Summary Results

| Workload | ns/op | Throughput | Heap / op | Allocs / op | Notes |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `Legacy Seal + Open` (4 KiB, JSON) | 323,260 ns | ~3,093 ops/s | 67,267 B | 85 | Re-parses & expands ML-KEM-1024 key each call |
| `Sealer + Opener` (4 KiB, JSON) | 226,496 ns | ~4,415 ops/s | 40,352 B | 67 | Pre-expanded keys (-30% latency, -40% RAM) |
| `Sealer + Opener` (4 KiB, Binary) | 220,330 ns | ~4,539 ops/s | **11,008 B** | 53 | Compact binary wire (-83.6% heap vs legacy) |
| `Sealer + Opener Parallel` (4 KiB, Binary, 14C) | **25,541 ns** | **~39,153 full Seal+Open/s** | 11,012 B | 53 | Lock-free linear multi-core scaling |
| **`SealStream` (16 MiB file, 64 KiB chunks)** | 2,965,438 ns | **5,657.58 MB/s (~5.66 GB/s)** | **8,750 B** | **32** | O(1) pooled memory, 1 Hybrid PQC KEM + AES-256-GCM |
| **`OpenStream` (16 MiB file, 64 KiB chunks)** | 2,820,275 ns | **5,948.79 MB/s (~5.95 GB/s)** | **6,320 B** | **28** | Full truncation, reorder & bit-flip authentication |

---

## Raw Output

```text
goos: darwin
goarch: arm64
pkg: github.com/cdbp-manager/klariiq-pqc
cpu: Apple M3 Max
BenchmarkLegacySealOpen4KB-14                    3295     323260 ns/op      67267 B/op    85 allocs/op
BenchmarkSealerOpenerJSON4KB-14                  5324     226496 ns/op      40352 B/op    67 allocs/op
BenchmarkSealerOpenerBinary4KB-14                5594     220330 ns/op      11008 B/op    53 allocs/op
BenchmarkSealerOpenerBinaryParallel4KB-14       46240      25541 ns/op      11012 B/op    53 allocs/op
BenchmarkStream16MB_Seal-14                       409    2965438 ns/op   5657.58 MB/s    8750 B/op    32 allocs/op
BenchmarkStream16MB_Open-14                       429    2820275 ns/op   5948.79 MB/s    6320 B/op    28 allocs/op
PASS
```

---

## Why It Is Both High-Speed and Cryptographically Strict

1. **Zero Compromises on Algorithm Strength**: Every operation still uses full **NIST Category 5 ML-KEM-1024** combined with ephemeral **X25519** and **AES-256-GCM** — no downgraded parameter sets, no non-standard fast hashes, no skipped validation.
2. **Pre-Expanded Lock-Free Handles (`NewSealer` / `NewOpener`)**: ML-KEM-1024 matrix expansion and public-key validation run once at initialization. Shared across goroutines with zero mutexes, scaling linearly across all CPU cores (~39,153 full Seal+Open/s on 14 cores).
3. **Compact Binary Wire Format (`SealBinary` / `OpenBinary`)**: Fixed 1,624-byte header (`KPQC` magic + version + mode + 6-byte KeyID + 32-byte X25519 EPK + 1,568-byte ML-KEM-1024 CT + 12-byte nonce) eliminates Base64 inflation and JSON allocation, cutting heap usage by **83.6%**.
4. **O(1)-Memory Authenticated Streaming (`SealStream` / `OpenStream`)**: Performs one Hybrid PQC KEM handshake per stream, then processes 64 KiB frames using `sync.Pool` buffers at **5.66–5.95 GB/s** with only **6–8 KiB total heap overhead** even for multi-gigabyte files. Each chunk binds `header || callerAAD || uint64(chunkIdx) || finalFlag` into AES-256-GCM and XORs `chunkIdx` into the 96-bit nonce, defeating chunk reordering, dropping, duplication, and premature truncation.
5. **Memory Zeroization**: Ephemeral shared secrets (`X25519` + `ML-KEM-1024`), HKDF PRK, and derived AES-256 keys are wiped with Go's built-in `clear()` immediately after cipher initialization.

## Reproducing Locally

```bash
go test -race -v ./...
go test -run='^$' -bench=. -benchmem -benchtime=1s ./...
```
