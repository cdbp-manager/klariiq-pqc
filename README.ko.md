# KLARiiQ Hybrid PQC (`klariiq-pqc`)

[English](README.md) | **한국어**

[![CI](https://github.com/cdbp-manager/klariiq-pqc/actions/workflows/ci.yml/badge.svg)](https://github.com/cdbp-manager/klariiq-pqc/actions/workflows/ci.yml)
[![Go 1.24+](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go)](https://go.dev/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0-2C323C)](go.mod)
[![NIST FIPS 203 ML-KEM](https://img.shields.io/badge/NIST-ML--KEM--1024-2C323C)](https://csrc.nist.gov/pubs/fips/203/final)
[![Korean KpqC](https://img.shields.io/badge/KpqC-SMAUG--T%20%7C%20NTRU%2B-E0002B)](BENCHMARKS.md)
[![Parallel Stream 18.9 GB/s](https://img.shields.io/badge/Stream-18.9%20GB%2Fs-2C323C)](BENCHMARKS.md)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-2C323C)](LICENSE)

주식회사 코드비플랫(KLARiiQ)이 투명한 암호 보안 검증을 위해 오픈소스로 공개하는 **외부 의존성 제로(순수 Go 100%) 암호 민첩성(Crypto-Agility) 하이브리드 양자내성암호 라이브러리 및 CLI**입니다.
글로벌 표준 **NIST FIPS 203 (`ML-KEM-1024`)**을 기본 탑재하며, 공공·국방 분야를 위한 **국산 KpqC 최종 선정 KEM 알고리즘(`SMAUG-T1/3/5`, `NTRU+768/864/1152`)**을 CGo나 외부 라이브러리 없이 순수 Go로 옵션 제공합니다.

---

## 암호 민첩성(Crypto-Agility): NIST FIPS 203 + 국산 KpqC (외부 의존성 0개)

파라미터 하나만 바꾸면 글로벌 표준과 국산 KpqC 알고리즘을 즉시 전환할 수 있습니다.

| 스위트 (`KEMSuite`) | 표준 규격 | 보안 등급 | 암호문 크기 | 1코어 Seal+Open (4 KiB) | 14코어 병렬 | 공식 KAT 검증 |
| :--- | :--- | :--- | ---: | ---: | ---: | :--- |
| **`ML-KEM-1024`** *(기본값)* | NIST FIPS 203 / 국정원 KCMVP 대상 | Category 5 (256비트) | 1,568 B | 213.2 µs (`9.1 KiB`) | 22.7 µs (초당 4.4만 건) | Go 표준 `crypto/mlkem` |
| **`SMAUG-T5`** (`T1`/`T3`) | 국산 KpqC v1.1.1 (2025 최종 선정) | Category 5 (256비트) | 1,376 B | **137.6 µs** (`8.7 KiB`) | **15.4 µs (초당 6.5만 건)** | **공식 KAT 300/300 통과** |
| **`NTRU+1152`** (`768`/`864`) | 국산 KpqC (2025 최종 선정) | Category 5 (256비트) | 1,728 B | **145.1 µs** (`9.2 KiB`) | **17.1 µs (초당 5.9만 건)** | **공식 KAT 300/300 통과** |

> **규정 안내**: `kpqc/ntruplus`와 `kpqc/smaugt`는 공식 KpqC 레퍼런스 규격을 순수 Go로 구현하고 총 600개 공식 KAT 테스트 벡터와 바이트 단위로 100% 일치 검증을 마쳤습니다. 공공·국방 선도 실증, BMT, 암호 민첩성 아키텍처 전환에 즉시 활용할 수 있으며, 국가기관 본사업의 공식 KCMVP 검증필 모듈 인증은 별도의 검증기관 심사 절차를 따릅니다.

---

## 실측 성능 벤치마크

![KLARiiQ Hybrid PQC 성능 벤치마크](assets/benchmark.svg)

Apple M3 Max (`go1.25.0`, `darwin/arm64`) 환경에서 외부 라이브러리 없이 **X25519 + 양자내성 KEM + HKDF-SHA256 + AES-256-GCM** 전 구간을 활성화해 측정한 결과입니다. `SMAUG-T`에 정확 정수 연산 기반 `P = 8,380,417` NTT 가속을 적용해 **원시 캡슐화 `18.3 µs`(기존 Toom-Cook 대비 7.3배 향상)**, **14코어 기준 초당 64,910건**으로 Go 표준 `ML-KEM-1024`보다도 빠른 성능을 순수 Go로 달성했습니다 (공식 KAT 300/300 100% 일치). 상세 원본 출력은 [BENCHMARKS.md](BENCHMARKS.md)에서 확인할 수 있습니다.

| 테스트 항목 | 소요 시간 | 처리량 | 힙 메모리 할당 | 할당 횟수 |
| :--- | ---: | ---: | ---: | ---: |
| 기존 `Seal + Open` (4 KiB, JSON, 1코어, ML-KEM-1024) | 307.3 µs | ~3,254 ops/s | 64.9 KiB | 55 |
| `Sealer + Opener` (4 KiB, Binary, 1코어, ML-KEM-1024) | 213.2 µs | ~4,691 ops/s | **9.1 KiB (-86%)** | **21 (-62%)** |
| **`Sealer + Opener` (4 KiB, Binary, 1코어, KpqC SMAUG-T5)** | **137.6 µs** | **~7,268 ops/s** | **8.7 KiB** | **21** |
| **`Sealer + Opener` (4 KiB, Binary, 14코어, KpqC SMAUG-T5)** | **15.4 µs** | **~64,910건/초** | **8.7 KiB** | **21** |
| **`Sealer + Opener` (4 KiB, Binary, 1코어, KpqC NTRU+1152)** | **145.1 µs** | **~6,892 ops/s** | **9.2 KiB** | **21** |
| **`Sealer + Opener` (4 KiB, Binary, 14코어, KpqC NTRU+1152)** | **17.1 µs** | **~58,558건/초** | **9.2 KiB** | **21** |
| **`Session` 암·복호화 (4 KiB, 14코어, 전 스위트 공통)** | **318 ns** | **~3,147,623건/초 (12.89 GB/s)** | **672 B** | **4** |
| `SealStream` (16 MiB 파일, 1코어, 전 스위트 공통) | 2.73 ms | **6.15 GB/s** (`6,153 MB/s`) | **7.9 KiB (O(1) RAM)** | **16** |
| **`SealStreamParallel` / `OpenStreamParallel` (16 MiB, 14코어)** | **0.88–0.92 ms** | **18.32–18.97 GB/s** | 88–95 KiB | ~835 |

---

## 암호 설계

| 구성 요소 | 알고리즘 | 표준 규격 |
| :--- | :--- | :--- |
| 고전 키 교환 | **X25519** (봉투·세션·스트림마다 임시 키 생성) | RFC 7748 |
| 양자내성 KEM (민첩성) | **ML-KEM-1024** *(기본)* · **SMAUG-T1/T3/T5** · **NTRU+768/864/1152** | NIST FIPS 203 · KpqC (2025) |
| 키 파생 (KEM 결합기) | **HKDF-SHA256** (`X25519_ss \|\| PQ_ss`, `key_id`·`suite`·`epk`·`pk` 바인딩) | RFC 5869 · PKC 2018 |
| 인증 암호화 (AEAD) | **AES-256-GCM** (96비트 Nonce, AAD 바인딩, AES-NI/ARMv8 가속) | NIST SP 800-38D |

### 보안 특성
- **하이브리드 이중 안전성**: 고전 **X25519**와 선택한 양자내성 KEM(`ML-KEM-1024`, `SMAUG-T`, `NTRU+`) 중 **어느 한쪽이 깨지더라도 기밀성이 유지**됩니다.
- **스위트 간 도메인 완전 분리**: 각 스위트는 고유 KeyID, HKDF 도메인 분리자, 바이너리 헤더 스위트 ID를 바인딩해 알고리즘 혼동·다운그레이드 공격을 원천 차단합니다.
- **하위 호환성 100% 유지**: 기본값 `ML-KEM-1024`는 `v1.0.0`~`v1.2.0`의 1,624바이트 v1 바이너리 포맷(`KPQC\x01...`)과 100% 호환되며, KpqC 스위트는 자체 식별형 v2 헤더(`KPQC\x02...`)를 사용합니다.
- **스트리밍 무결성 보장**: CRYPTO 2015 STREAM AEAD 구조로 모든 64 KiB 청크 태그에 헤더·AAD·64비트 순번·마지막 청크 플래그를 바인딩해 순서 변경·누락·복제·잘림을 차단합니다.
- **외부 의존성 0개**: `go.mod`에 외부 모듈 `require`가 단 한 줄도 없습니다 (`crypto/ecdh`, `crypto/mlkem`, `crypto/sha3`, `crypto/aes`, `crypto/cipher` 표준 라이브러리 100%).

---

## 빠른 시작 (Go 라이브러리)

```bash
go get github.com/cdbp-manager/klariiq-pqc@v1.3.0
```

### 1. 기본(NIST ML-KEM-1024) 또는 국산 KpqC (`SMAUG-T5` / `NTRU+1152`)

```go
// 기본값 (NIST FIPS 203 ML-KEM-1024):
priv, pub, _ := pqc.GenerateKeyPair()

// 공공·국방용 국산 KpqC 옵션:
// priv, pub, _ := pqc.GenerateKeyPairWithSuite(pqc.SuiteSMAUGT5)
// priv, pub, _ := pqc.GenerateKeyPairWithSuite(pqc.SuiteNTRUPlus1152)

sealer, _ := pqc.NewSealer(pub)   // 키 파일의 알고리즘 자동 감지, Lock-Free 공유
opener, _ := pqc.NewOpener(priv)

wire, _ := sealer.SealBinary([]byte("기밀 데이터 페이로드"), []byte("doc:2026-001"))
plaintext, _ := opener.OpenBinary(wire, []byte("doc:2026-001"))
```

### 2. 초고속 하이브리드 PQC `Session` (초당 315만 건 · 24B 오버헤드)

```go
handshake, tx, _ := sealer.NewSession([]byte("tenant:alpha"))
defer tx.Close()

rx, _ := opener.OpenSession(handshake, []byte("tenant:alpha"))
defer rx.Close()

var wireBuf, plainBuf []byte
wireBuf, _ = tx.EncryptAppend(wireBuf[:0], []byte("record-payload"), []byte("row:1"))
plainBuf, _ = rx.DecryptAppend(plainBuf[:0], wireBuf, []byte("row:1"))
```

### 3. 멀티코어 병렬 스트리밍 (`18.9 GB/s` · NIST / KpqC 전 스위트 동일)

```go
_, _ = sealer.SealStreamParallel(dstFile, srcFile, []byte("file:backup.tar"), 0)
_, _ = opener.OpenStreamParallel(outFile, encFile, []byte("file:backup.tar"), 0)
```

### 4. 순수 Go KpqC 원시 KEM 패키지 단독 사용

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

## 빠른 시작 (CLI)

```bash
go build -o klariiq-pqc ./cmd/klariiq-pqc

# 키 쌍 생성 (기본: ml-kem-1024 / 국산 KpqC: smaug-t1/3/5, ntru+768/864/1152)
./klariiq-pqc keygen -kem ml-kem-1024 -priv pqc_priv.json   -pub pqc_pub.json
./klariiq-pqc keygen -kem smaug-t5    -priv smaug_priv.json -pub smaug_pub.json
./klariiq-pqc keygen -kem ntru+1152   -priv ntru_priv.json  -pub ntru_pub.json

# 봉투 암·복호화 (키 파일의 NIST/KpqC 스위트 자동 인식)
echo "Hello Quantum-Safe World" | ./klariiq-pqc seal -pub smaug_pub.json -aad "gov-v1" -out secret.pqc.json
./klariiq-pqc open -priv smaug_priv.json -aad "gov-v1" -in secret.pqc.json

# 멀티코어 대용량 바이너리 스트리밍 (최대 18.9 GB/s)
./klariiq-pqc seal-stream -pub ntru_pub.json -aad "file-v1" -in archive.tar -out archive.tar.kpqc
./klariiq-pqc open-stream -priv ntru_priv.json -aad "file-v1" -in archive.tar.kpqc -out restored.tar
```

---

## 테스트 및 공식 KAT 검증

```bash
# 내장 동시성(-race) 테스트 + 6종 KpqC 공식 KAT count=0 자동 검증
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

## 보안 제보 및 제품 안내

- 보안 취약점은 공개 이슈가 아닌 [SECURITY.md](SECURITY.md)의 비공개 채널로 제보해 주세요.
- 서드파티 알고리즘 규격 출처 표기: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
- **KLARiiQ 양자내성 보안 제품군** 소개: https://klariiq.com

## 라이선스

Apache License 2.0 — Copyright © 2026-2027 주식회사 코드비플랫 (CODEBPLAT Inc.).
