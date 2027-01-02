# KLARiiQ Hybrid PQC (`klariiq-pqc`)

[English](README.md) | **한국어**

[![CI](https://github.com/cdbp-manager/klariiq-pqc/actions/workflows/ci.yml/badge.svg)](https://github.com/cdbp-manager/klariiq-pqc/actions/workflows/ci.yml)
[![Go 1.24+](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go)](https://go.dev/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0-16a34a)](go.mod)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-2C323C)](LICENSE)

외부 의존성 제로(순수 Go 100%) 기반의 **암호 민첩성(Crypto-Agility) 하이브리드 양자내성암호 봉투·세션·병렬 스트리밍 라이브러리 및 CLI**입니다. 글로벌 표준 **NIST FIPS 203 (`ML-KEM-1024`)**과 공공·국방용 **국산 KpqC (`SMAUG-T1/3/5`, `NTRU+768/864/1152`)**를 CGo·외부 모듈 없이 지원하며, 최대 **18.9 GB/s** 병렬 스트리밍과 **초당 315만 회** 세션 암복호화를 제공합니다.

## 빠른 시작 (Quick Start)

```bash
go get github.com/cdbp-manager/klariiq-pqc@v1.3.0
```

### 1. 메시지 단위 바이너리 봉투 암호화 (`Sealer` / `Opener`)

```go
// 기본값: NIST FIPS 203 ML-KEM-1024
priv, pub, _ := pqc.GenerateKeyPair()

// 옵션: 국산 KpqC (SuiteSMAUGT5, SuiteNTRUPlus1152 등)
// priv, pub, _ := pqc.GenerateKeyPairWithSuite(pqc.SuiteSMAUGT5)

sealer, _ := pqc.NewSealer(pub)   // 스위트 자동 감지, 고루틴 무잠금(lock-free) 동시성 안전
opener, _ := pqc.NewOpener(priv)

wire, _ := sealer.SealBinary([]byte("기밀 데이터"), []byte("doc:2026-001"))
plaintext, _ := opener.OpenBinary(wire, []byte("doc:2026-001"))
```

### 2. 초고속 하이브리드 PQC `Session` (초당 315만 건 · 오버헤드 24B)

```go
handshake, tx, _ := sealer.NewSession([]byte("tenant:alpha"))
defer tx.Close()

rx, _ := opener.OpenSession(handshake, []byte("tenant:alpha"))
defer rx.Close()

var wireBuf, plainBuf []byte
wireBuf, _ = tx.EncryptAppend(wireBuf[:0], []byte("record-payload"), []byte("row:1"))
plainBuf, _ = rx.DecryptAppend(plainBuf[:0], wireBuf, []byte("row:1"))
```

### 3. 멀티코어 병렬 스트리밍 (`18.9 GB/s` · 싱글코어 O(1) 메모리 호환)

```go
// workers=0: 전 CPU 코어 활용 (~18.6 GB/s) / workers=1: <10 KiB 메모리 (~6.1 GB/s)
_, _ = sealer.SealStreamParallel(dstFile, srcFile, []byte("file:backup.tar"), 0)
_, _ = opener.OpenStreamParallel(outFile, encFile, []byte("file:backup.tar"), 0)
```

### 4. 국산 KpqC 독립 서브패키지 직접 사용

```go
import (
    "github.com/cdbp-manager/klariiq-pqc/kpqc/smaugt"
    "github.com/cdbp-manager/klariiq-pqc/kpqc/ntruplus"
)

dk, ek, _ := smaugt.GenerateKey(smaugt.SMAUGT5)
ss1, ct := ek.Encapsulate()
ss2, _ := dk.Decapsulate(ct)
```

## 지원 알고리즘 (암호 민첩성)

파라미터 1개로 양자내성 알고리즘을 교체할 수 있으며, 모든 스위트는 스위트 간 도메인 분리가 적용된 `X25519 + PQ-KEM + HKDF-SHA256 + AES-256-GCM` 구조를 공유합니다.

| 스위트 (`KEMSuite`) | 표준 규격 | 보안 등급 | 암호문 크기 | 검증 상태 |
| :--- | :--- | :--- | ---: | :--- |
| **`ML-KEM-1024`** *(기본값)* | NIST FIPS 203 | Category 5 (256-bit) | 1,568 B | Go 표준 `crypto/mlkem` |
| **`SMAUG-T5`** (`T1`/`T3`) | 국산 KpqC v1.1.1 (2025) | Category 5 (256-bit) | 1,376 B | 공식 KAT **300/300 PASS** |
| **`NTRU+1152`** (`768`/`864`) | 국산 KpqC (2025) | Category 5 (256-bit) | 1,728 B | 공식 KAT **300/300 PASS** |

> **보안 감사 및 검증 안내**: 본 라이브러리는 아직 제3자 독립 보안감사를 거치지 않았습니다. `ML-KEM-1024`는 Go 표준 상수시간 `crypto/mlkem`을 직접 사용하며, `kpqc/smaugt` 및 `kpqc/ntruplus`는 공식 KpqC KAT 벡터 600건과 비트 단위 일치 검증을 통과했습니다. 국가·공공기관 정식 KCMVP 암호모듈 검증은 별도 시험기관 검증 절차 대상입니다.

## 성능 벤치마크

![KLARiiQ Hybrid PQC Performance Benchmarks](assets/benchmark.svg)

Apple M3 Max (`go1.25.0`, `darwin/arm64`)에서 **X25519 + PQ-KEM + HKDF-SHA256 + AES-256-GCM** 전체 적용 기준 측정치입니다. 순수 Go `SMAUG-T5`는 `P = 8,380,417` 정밀 NTT 가속으로 `18.3 µs` Encaps(Toom-Cook 대비 7.3배 향상)를 달성했습니다. 전체 원본 측정 결과는 [BENCHMARKS.md](BENCHMARKS.md)를 참고하세요.

| 워크로드 | 지연시간 / op | 처리량 | 힙 / op | 할당 / op |
| :--- | ---: | ---: | ---: | ---: |
| `Sealer + Opener` (4 KiB, Binary, 1C, `ML-KEM-1024`) | 213.2 µs | ~4,691 ops/s | 9.1 KiB | 21 |
| `Sealer + Opener` (4 KiB, Binary, 14C, `SMAUG-T5`) | **15.4 µs** | **~64,910 full KEM+AEAD/s** | **8.7 KiB** | 21 |
| `Sealer + Opener` (4 KiB, Binary, 14C, `NTRU+1152`) | **17.1 µs** | **~58,558 full KEM+AEAD/s** | 9.2 KiB | 21 |
| **`Session` Enc+Dec (4 KiB, 14C, 전 스위트 공통)** | **318 ns** | **~315만 ops/s (12.89 GB/s)** | **672 B** | **4** |
| **`SealStreamParallel` / `OpenStreamParallel` (16 MiB, 14C)** | **0.88–0.92 ms** | **18.32–18.97 GB/s** | 88–95 KiB | ~835 |

## 암호 설계 구조

| 계층 | 알고리즘 | 표준·근거 |
| :--- | :--- | :--- |
| 고전 키교환 | **X25519** (봉투·세션·스트림별 임시 키) | RFC 7748 |
| 양자내성 KEM | **ML-KEM-1024** · **SMAUG-T1/3/5** · **NTRU+768/864/1152** | NIST FIPS 203 · KpqC (2025) |
| 하이브리드 키 유도 | **HKDF-SHA256** (`X25519_ss \|\| PQ_ss`, `key_id`·`suite`·`epk`·`pk` 바인딩) | RFC 5869 · PKC 2018 |
| 인증 암호화 | **AES-256-GCM** (96-bit 논스, 64 KiB 청크 STREAM AEAD) | NIST SP 800-38D · CRYPTO 2015 |

핵심 보안 속성:
- **하이브리드 안전성**: 고전 X25519와 선택한 양자내성 KEM 중 **어느 하나만 안전해도 기밀성 유지**.
- **하위 호환성**: `ML-KEM-1024`는 v1 헤더(`KPQC\x01...`)를 유지하고, KpqC 스위트는 자체 식별 v2 헤더(`KPQC\x02...`)를 사용합니다.
- **스트림 무결성**: 모든 64 KiB 청크 태그에 헤더·AAD·64비트 청크 인덱스·최종 청크 플래그를 바인딩해 순서 변조·누락·잘림을 차단합니다.
- **무잠금 & 메모리 소거**: 고루틴 병렬 호출에 안전하며 임시 비밀키는 `clear()`로 즉시 소거합니다.

## CLI 사용법

```bash
# Homebrew (macOS · Linux) 또는 go install
brew install cdbp-manager/tap/klariiq-pqc
# 또는: go install github.com/cdbp-manager/klariiq-pqc/cmd/klariiq-pqc@v1.3.1

# 키 생성 (ml-kem-1024 | smaug-t1/3/5 | ntru+768/864/1152)
klariiq-pqc keygen -kem ml-kem-1024 -priv pqc_priv.json -pub pqc_pub.json
klariiq-pqc keygen -kem smaug-t5    -priv smaug_priv.json -pub smaug_pub.json

# JSON 봉투 암호화 (키 파일에서 알고리즘 자동 감지)
echo "Hello Quantum-Safe World" | klariiq-pqc seal -pub smaug_pub.json -aad "demo" -out secret.pqc.json
klariiq-pqc open -priv smaug_priv.json -aad "demo" -in secret.pqc.json

# 멀티코어 병렬 바이너리 스트리밍 (최대 18.9 GB/s)
klariiq-pqc seal-stream -pub pqc_pub.json -aad "file-v1" -in archive.tar -out archive.tar.kpqc
klariiq-pqc open-stream -priv pqc_priv.json -aad "file-v1" -in archive.tar.kpqc -out restored.tar
```

## 테스트 · KAT 검증 · 퍼징

```bash
# 동시성(-race) 테스트 + 6종 KpqC 공식 KAT count=0 자동 검증
go test -race -v ./...

# 전체 600개 공식 KpqC KAT 벡터 일괄 검증 (공식 .rsp 파일 경로 지정 시)
NTRUPLUS_KAT_DIR=/path/to/ntruplus/KAT SMAUGT_KAT_DIR=/path/to/SMAUG-T-1.1.1/kat go test -v ./kpqc/...

# 바이너리 와이어 포맷 퍼징 검증
go test -fuzz=FuzzOpenBinaryAndStream -fuzztime=10s .

# 벤치마크 실행
go test -run='^$' -bench=. -benchmem -benchtime=1s ./...
```

## 관련 오픈소스 프로젝트

- **[`klariiq-probe`](https://github.com/cdbp-manager/klariiq-probe)** — 외부 의존성 0개 순수 Go 양자내성 TLS(`X25519MLKEM768`) · 47일 단기 인증서 · CycloneDX 1.6 CBOM 진단 스캐너
- **KLARiiQ 양자내성 보안 제품군**: https://klariiq.com

## 보안 제보 및 라이선스

- 취약점 비공개 제보: [SECURITY.md](SECURITY.md) · 규격 출처: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) · 기여 안내: [CONTRIBUTING.md](CONTRIBUTING.md)
- [Apache License 2.0](LICENSE) — Copyright © 2026-2027 주식회사 코드비플랫 (CODEBPLAT Inc.).
