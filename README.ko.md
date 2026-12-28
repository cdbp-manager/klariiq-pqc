# KLARiiQ Hybrid PQC (`klariiq-pqc`)

[English](README.md) | **한국어**

[![Go 1.24+](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go)](https://go.dev/)
[![FIPS 203 ML-KEM-1024](https://img.shields.io/badge/NIST-FIPS%20203%20ML--KEM--1024-2C323C)](https://csrc.nist.gov/pubs/fips/203/final)
[![Streaming 5.9 GB/s](https://img.shields.io/badge/Streaming-5.9%20GB%2Fs%20O(1)%20RAM-E0002B)](BENCHMARKS.md)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-2C323C)](LICENSE)

주식회사 코드비플랫(KLARiiQ)이 투명한 암호 보안 검증을 위해 오픈소스로 공개하는 **외부 의존성 제로(Go 표준 라이브러리 100%) 초고성능 하이브리드 양자내성암호(PQC) 봉투·스트리밍 암호화 라이브러리 및 CLI**입니다.

---

## 실측 성능 벤치마크

![KLARiiQ Hybrid PQC v1.1.0 성능 벤치마크](assets/benchmark.svg)

Apple M3 Max (`go1.25.0`, `darwin/arm64`) 환경에서 외부 라이브러리 없이 **X25519 + NIST FIPS 203 ML-KEM-1024 + AES-256-GCM** 전 구간을 활성화해 측정한 결과입니다. 원본 출력 및 재현 방법은 [BENCHMARKS.md](BENCHMARKS.md)에서 확인할 수 있습니다.

| 테스트 항목 | 소요 시간 | 처리량 | 힙 메모리 할당 | 할당 횟수 |
| :--- | ---: | ---: | ---: | ---: |
| 기존 `Seal + Open` (4 KiB, JSON) | 323.3 µs | ~3,093 ops/s | 67.3 KiB | 85 |
| `Sealer + Opener` (4 KiB, JSON) | 226.5 µs | ~4,415 ops/s | 40.4 KiB (-40%) | 67 |
| `Sealer + Opener` (4 KiB, Binary) | 220.3 µs | ~4,539 ops/s | **11.0 KiB (-84%)** | 53 |
| **`Sealer + Opener` 병렬 (4 KiB, Binary, 14코어)** | **25.5 µs** | **~39,153건/초** | 11.0 KiB | 53 |
| **`SealStream` (16 MiB 파일, 64 KiB 청크)** | 2.97 ms | **5.66 GB/s** (`5,657 MB/s`) | **8.8 KiB (O(1) RAM)** | **32** |
| **`OpenStream` (16 MiB 파일, 64 KiB 청크)** | 2.82 ms | **5.95 GB/s** (`5,949 MB/s`) | **6.3 KiB (O(1) RAM)** | **28** |

---

## 암호 설계

| 구성 요소 | 알고리즘 | 표준 규격 |
| :--- | :--- | :--- |
| 고전 키 교환 | **X25519** (봉투·스트림마다 임시 키 생성) | RFC 7748 |
| 양자내성 KEM | **ML-KEM-1024** (NIST 보안 최상위 등급 Category 5) | NIST FIPS 203 (`crypto/mlkem`) |
| 키 파생 (KEM 결합기) | **HKDF-SHA256** (`X25519_ss \|\| MLKEM_ss`, `key_id`·`epk`·`pk` 바인딩) | RFC 5869 |
| 인증 암호화 (AEAD) | **AES-256-GCM** (96비트 난수 Nonce, AAD 바인딩, AES-NI/ARMv8 가속) | NIST SP 800-38D |

### 보안 특성
- **하이브리드 이중 안전성**: 기존 **X25519**와 양자내성 **ML-KEM-1024** 중 **어느 한쪽이 깨지더라도 기밀성이 유지**됩니다.
- **선수집 후복호화(HNDL) 방어**: 저장된 데이터, 래핑된 DEK, 대용량 파일 전송 구간을 미래의 양자컴퓨터 해독 위협으로부터 보호합니다.
- **스트리밍 무결성 보장**: `SealStream` / `OpenStream`은 모든 64 KiB 청크의 AES-256-GCM 인증 태그에 전체 바이너리 헤더·사용자 AAD·64비트 청크 순번·마지막 청크 플래그를 바인딩하여 **청크 순서 변경·중간 누락·복제·후행 바이트 삽입·조기 잘림(Truncation)** 공격을 원천 차단합니다.
- **Lock-Free 동시성 및 메모리 소거**: `Sealer`와 `Opener`는 락 없이 멀티코어 고루틴에서 안전하게 공유할 수 있으며, 사용이 끝난 임시 공유비밀과 파생 키는 `clear()`로 즉시 메모리에서 지웁니다.
- **외부 의존성 0개**: 검증된 Go 표준 라이브러리만으로 100% 구현했습니다.

---

## 빠른 시작 (Go 라이브러리)

```bash
go get github.com/cdbp-manager/klariiq-pqc@v1.1.0
```

### 고성능 재사용 핸들 `Sealer` / `Opener` (Binary · JSON)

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

	// 최초 1회만 키 파싱 후, 모든 고루틴에서 락 없이 재사용
	sealer, err := pqc.NewSealer(pub)
	if err != nil {
		panic(err)
	}
	opener, err := pqc.NewOpener(priv)
	if err != nil {
		panic(err)
	}

	aad := []byte("record-id:2026-001")
	wire, err := sealer.SealBinary([]byte("기밀 데이터 페이로드"), aad)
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

### 대용량 O(1) 메모리 스트리밍 암호화 (`SealStream` / `OpenStream`)

```go
// 수십~수백 GB 파일도 일정한 소량 메모리(~8 KiB 힙)로 초당 5.6 GB/s 이상 암호화
if _, err := sealer.SealStream(dstFile, srcFile, []byte("file:backup.tar")); err != nil {
	panic(err)
}
if _, err := opener.OpenStream(outFile, encFile, []byte("file:backup.tar")); err != nil {
	panic(err)
}
```

## 빠른 시작 (CLI)

```bash
# 빌드
go build -o klariiq-pqc ./cmd/klariiq-pqc

# 1. X25519 + ML-KEM-1024 키 쌍 생성
./klariiq-pqc keygen -priv pqc_priv.json -pub pqc_pub.json

# 2. JSON 봉투 암호화 (설정값·소용량 데이터·DEK 래핑)
echo "Hello Quantum-Safe World" | ./klariiq-pqc seal -pub pqc_pub.json -aad "demo" -out secret.pqc.json
./klariiq-pqc open -priv pqc_priv.json -aad "demo" -in secret.pqc.json

# 3. 초고속 바이너리 스트리밍 암호화 (대용량 파일, ~5.6+ GB/s, O(1) 메모리)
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

Apache License 2.0 — Copyright © 2026 주식회사 코드비플랫 (CodeBPlat Inc.).
