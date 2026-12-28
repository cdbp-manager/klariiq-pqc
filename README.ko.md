# KLARiiQ Hybrid PQC (`klariiq-pqc`)

[English](README.md) | **한국어**

[![Go 1.24+](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go)](https://go.dev/)
[![FIPS 203 ML-KEM-1024](https://img.shields.io/badge/NIST-FIPS%20203%20ML--KEM--1024-2C323C)](https://csrc.nist.gov/pubs/fips/203/final)
[![Parallel Stream 18.9 GB/s](https://img.shields.io/badge/Stream-18.9%20GB%2Fs-E0002B)](BENCHMARKS.md)
[![Session 3.1M ops/s](https://img.shields.io/badge/Session-3.1M%20ops%2Fs-2C323C)](BENCHMARKS.md)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-2C323C)](LICENSE)

주식회사 코드비플랫(KLARiiQ)이 투명한 암호 보안 검증을 위해 오픈소스로 공개하는 **외부 의존성 제로(Go 표준 라이브러리 100%) 초고성능 하이브리드 양자내성암호(PQC) 봉투·세션·병렬 스트리밍 암호화 라이브러리 및 CLI**입니다.

---

## 실측 성능 벤치마크

![KLARiiQ Hybrid PQC v1.2.0 성능 벤치마크](assets/benchmark.svg)

Apple M3 Max (`go1.25.0`, `darwin/arm64`) 환경에서 외부 라이브러리 없이 **X25519 + NIST FIPS 203 ML-KEM-1024 + AES-256-GCM** 전 구간을 활성화해 측정한 결과입니다. 원본 출력 및 재현 방법은 [BENCHMARKS.md](BENCHMARKS.md)에서 확인할 수 있습니다.

| 테스트 항목 | 소요 시간 | 처리량 | 힙 메모리 할당 | 할당 횟수 |
| :--- | ---: | ---: | ---: | ---: |
| 기존 `Seal + Open` (4 KiB, JSON, 1코어) | 307.3 µs | ~3,254 ops/s | 64.9 KiB | 55 |
| `Sealer + Opener` (4 KiB, Binary, 1코어) | 208.0 µs | ~4,809 ops/s | **9.1 KiB (-86%)** | **21 (-62%)** |
| `Sealer + Opener` (4 KiB, Binary, 14코어) | **22.7 µs** | **~43,985건/초** | 9.1 KiB | 21 |
| **`Session` 암·복호화 (4 KiB, 1코어)** | **1.52 µs** | **~656,598건/초 (2.69 GB/s)** | **672 B** | **4** |
| **`Session` 암·복호화 (4 KiB, 14코어)** | **321 ns** | **~3,114,295건/초 (12.76 GB/s)** | **672 B** | **4** |
| `SealStream` (16 MiB 파일, 1코어) | 2.80 ms | **5.99 GB/s** (`5,993 MB/s`) | **7.8 KiB (O(1) RAM)** | **16** |
| **`SealStreamParallel` (16 MiB 파일, 14코어)** | **0.90 ms** | **18.57 GB/s** (`18,571 MB/s`) | 91.9 KiB | 838 |
| **`OpenStreamParallel` (16 MiB 파일, 14코어)** | **0.89 ms** | **18.94 GB/s** (`18,942 MB/s`) | 85.8 KiB | 834 |

### 실무 체감 성능
- **10 GB 파일 암호화에 단 약 0.54초**: 멀티코어 병렬 스트리밍이 **18.57~18.94 GB/s**(단일 코어에서도 **5.99 GB/s · 힙 7.8 KiB**)에 달해 10G 네트워크(~1.25 GB/s)나 엔터프라이즈 NVMe SSD보다 훨씬 빠르므로, 하이브리드 양자내성암호를 켜도 전송 병목이 사실상 **0%**입니다.
- **초당 311만 건 처리 (`321 ns/op`, `12.76 GB/s`)**: `Session` 모드는 최초 1회 `X25519 + ML-KEM-1024` 핸드셰이크 후 최대 `2^32`건의 메시지·DB 레코드를 건당 **24바이트 오버헤드**로 처리합니다 (기존 단건 봉투 대비 **957배**).
- **Zero-Alloc 스택 HKDF·AAD**: 단건 바이너리 봉투의 힙 할당을 **86%(`9.1 KiB`)**, 할당 횟수를 **62%(`21회`)** 줄이면서 14코어 기준 초당 **43,985건의 완전한 하이브리드 PQC 암·복호화**를 수행합니다.

---

## 암호 설계

| 구성 요소 | 알고리즘 | 표준 규격 |
| :--- | :--- | :--- |
| 고전 키 교환 | **X25519** (봉투·세션·스트림마다 임시 키 생성) | RFC 7748 |
| 양자내성 KEM | **ML-KEM-1024** (NIST 보안 최상위 등급 Category 5) | NIST FIPS 203 (`crypto/mlkem`) |
| 키 파생 (KEM 결합기) | **HKDF-SHA256** (`X25519_ss \|\| MLKEM_ss`, `key_id`·`epk`·`pk` 바인딩) | RFC 5869 |
| 인증 암호화 (AEAD) | **AES-256-GCM** (96비트 Nonce, AAD 바인딩, AES-NI/ARMv8 가속) | NIST SP 800-38D |

### 보안 특성
- **하이브리드 이중 안전성**: 기존 **X25519**와 양자내성 **ML-KEM-1024** 중 **어느 한쪽이 깨지더라도 기밀성이 유지**됩니다.
- **선수집 후복호화(HNDL) 방어**: 저장된 데이터, 래핑된 DEK, 실시간 세션, 대용량 파일 전송 구간을 미래의 양자컴퓨터 해독 위협으로부터 보호합니다.
- **스트리밍 무결성 보장**: 단일 코어(`SealStream`/`OpenStream`)와 병렬(`SealStreamParallel`/`OpenStreamParallel`)은 **100% 동일한 바이너리 포맷**으로 상호 호환되며, 모든 64 KiB 청크 태그에 전체 헤더·AAD·64비트 순번·마지막 청크 플래그를 바인딩해 **청크 순서 변경·누락·복제·잘림(Truncation)** 공격을 원천 차단합니다.
- **Lock-Free 동시성 및 메모리 소거**: `Sealer`·`Opener`·`Session`은 락 없이 멀티코어 고루틴에서 안전하게 공유할 수 있으며, 임시 공유비밀과 파생 키는 `clear()`로 즉시 메모리에서 소거합니다.
- **외부 의존성 0개**: 검증된 Go 표준 라이브러리만으로 100% 구현했습니다.

### 근거 표준 및 학계 연구 레퍼런스
`klariiq-pqc`는 검증되지 않은 독자 암호를 발명하지 않고, 국제 표준과 암호학계에서 안전성이 증명된 연구 구조를 정석대로 조합했습니다.
- **NIST FIPS 203 (ML-KEM, 2024)**: 양자내성 격자 기반 키 캡슐화 국제 표준 (CRYSTALS-Kyber).
- **하이브리드 KEM 결합기 (Hybrid KEM Combiner)**: Giacon·Heuer·Poettering (PKC 2018, *KEM Combiners*) 및 **IETF CFRG Hybrid KEMs / NIST SP 800-227** 권고안에 따라 두 공유비밀과 임시·정적 공개키, 도메인 분리자를 HKDF-SHA256에 함께 바인딩.
- **STREAM 청크 스트리밍 AEAD**: Hoang·Reyhanitabar·Rogaway·Vizár (CRYPTO 2015, *Online Authenticated-Encryption*) 구조 — 카운터 XOR Nonce와 청크 순번·마지막 청크 플래그 AAD 바인딩으로 O(1) 메모리에서 순서 변조·누락·잘림 공격을 수학적으로 차단.
- **RFC 7748 (X25519)** · **RFC 5869 (HKDF)** · **NIST SP 800-38D (AES-GCM)** · Go 공식 상수시간 `crypto/mlkem` 구현.

---

## 빠른 시작 (Go 라이브러리)

```bash
go get github.com/cdbp-manager/klariiq-pqc@v1.2.0
```

### 1. 단건 바이너리 봉투 암호화 (`Sealer` / `Opener`)

```go
priv, pub, _ := pqc.GenerateKeyPair()
sealer, _ := pqc.NewSealer(pub)   // 1회 파싱 후 고루틴 Lock-Free 재사용
opener, _ := pqc.NewOpener(priv)

wire, _ := sealer.SealBinary([]byte("기밀 데이터 페이로드"), []byte("doc:2026-001"))
plaintext, _ := opener.OpenBinary(wire, []byte("doc:2026-001"))
```

### 2. 초고속 하이브리드 PQC `Session` (초당 311만 건 · 24B 오버헤드)

```go
handshake, tx, _ := sealer.NewSession([]byte("tenant:alpha"))
defer tx.Close()

rx, _ := opener.OpenSession(handshake, []byte("tenant:alpha"))
defer rx.Close()

var wireBuf, plainBuf []byte
wireBuf, _ = tx.EncryptAppend(wireBuf[:0], []byte("record-payload"), []byte("row:1"))
plainBuf, _ = rx.DecryptAppend(plainBuf[:0], wireBuf, []byte("row:1"))
```

### 3. 멀티코어 병렬 스트리밍 (`18.9 GB/s` · 단일 코어 100% 호환)

```go
// workers=0: 전 코어 병렬(~18.6 GB/s) / workers=1: O(1) <10 KiB 메모리(~6.0 GB/s)
_, _ = sealer.SealStreamParallel(dstFile, srcFile, []byte("file:backup.tar"), 0)
_, _ = opener.OpenStreamParallel(outFile, encFile, []byte("file:backup.tar"), 0)
```

## 빠른 시작 (CLI)

```bash
go build -o klariiq-pqc ./cmd/klariiq-pqc

# 1. X25519 + ML-KEM-1024 키 쌍 생성
./klariiq-pqc keygen -priv pqc_priv.json -pub pqc_pub.json

# 2. JSON 봉투 암호화 (설정값·소용량 데이터·DEK 래핑)
echo "Hello Quantum-Safe World" | ./klariiq-pqc seal -pub pqc_pub.json -aad "demo" -out secret.pqc.json
./klariiq-pqc open -priv pqc_priv.json -aad "demo" -in secret.pqc.json

# 3. 멀티코어 바이너리 스트리밍 암호화 (대용량 파일, 최대 18.9 GB/s)
./klariiq-pqc seal-stream -pub pqc_pub.json -aad "file-v1" -in archive.tar -out archive.tar.kpqc
./klariiq-pqc open-stream -priv pqc_priv.json -aad "file-v1" -in archive.tar.kpqc -out restored.tar
```

---

## 테스트 및 벤치마크 실행

```bash
go test -race -v ./...
go test -run='^$' -bench=. -benchmem -benchtime=1s ./...
```

## 보안 제보 및 제품 안내

- 보안 취약점은 공개 이슈가 아닌 [SECURITY.md](SECURITY.md)의 비공개 채널로 제보해 주세요.
- 엔터프라이즈 양자내성 보안 파일 전송 솔루션 **KLARiiQ Transfer** 소개: https://klariiq.com

## 라이선스

Apache License 2.0 — Copyright © 2026 주식회사 코드비플랫 (CODEBPLAT Inc.).
