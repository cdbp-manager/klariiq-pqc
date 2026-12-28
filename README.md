# KLARiiQ Hybrid PQC (`klariiq-pqc`)

[![Go 1.24+](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go)](https://go.dev/)
[![FIPS 203 ML-KEM-1024](https://img.shields.io/badge/NIST-FIPS%20203%20ML--KEM--1024-2C323C)](https://csrc.nist.gov/pubs/fips/203/final)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-2C323C)](LICENSE)

Zero-dependency Go library and CLI for **Hybrid Post-Quantum Envelope Encryption**, developed and open-sourced by **CodeBPlat Inc. (KLARiiQ)** for transparent cryptographic verification.

> **한국어 안내**: 주식회사 코드비플랫(KLARiiQ)이 투명한 보안 검증을 위해 오픈소스로 공개하는 **외부 의존성 제로(Go 표준 라이브러리 100%) 하이브리드 양자내성암호(PQC) 봉투 암호화 라이브러리 및 CLI**입니다.

---

## Cryptographic Construction (암호 설계)

| Component | Algorithm | Standard |
| :--- | :--- | :--- |
| Classical Key Exchange | **X25519** (ephemeral per envelope) | RFC 7748 |
| Post-Quantum KEM | **ML-KEM-1024** (NIST Security Category 5) | NIST FIPS 203 (`crypto/mlkem`) |
| Key Derivation (KEM Combiner) | **HKDF-SHA256** (`X25519_ss \|\| MLKEM_ss`, bound to `key_id`, `epk`, `pk`) | RFC 5869 |
| Authenticated Encryption | **AES-256-GCM** (random 96-bit nonce, AAD-bound) | NIST SP 800-38D |

### Security Properties
- **Hybrid Guarantee (하이브리드 이중 안전성)**: Confidentiality holds as long as **either** classical X25519 **or** post-quantum ML-KEM-1024 remains unbroken.
- **Harvest Now, Decrypt Later (HNDL) Protection**: Defends stored data, wrapped DEKs, and sealed submissions against future cryptographically relevant quantum computers.
- **Zero Third-Party Dependencies**: Built 100% on the audited Go standard library (`crypto/mlkem`, `crypto/ecdh`, `crypto/aes`, `crypto/cipher`, `crypto/sha256`, `crypto/hmac`).
- **Context & Integrity Binding**: Every envelope binds `key_id`, ephemeral public key, protocol domain separator, and caller-supplied AAD into key derivation and GCM authentication.

---

## Quick Start (Go Library)

```bash
go get github.com/cdbp-manager/klariiq-pqc
```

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

	aad := []byte("record-id:2026-001")
	env, err := pqc.Seal(pub, []byte("Confidential payload"), aad)
	if err != nil {
		panic(err)
	}

	plaintext, err := pqc.Open(priv, env, aad)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(plaintext))
}
```

## Quick Start (CLI)

```bash
# Build
go build -o klariiq-pqc ./cmd/klariiq-pqc

# 1. Generate X25519 + ML-KEM-1024 keypair
./klariiq-pqc keygen -priv pqc_priv.json -pub pqc_pub.json

# 2. Encrypt (Seal) using public key only
echo "Hello Quantum-Safe World" | ./klariiq-pqc seal -pub pqc_pub.json -aad "demo" -out secret.pqc.json

# 3. Decrypt (Open) using private key
./klariiq-pqc open -priv pqc_priv.json -aad "demo" -in secret.pqc.json
```

---

## Testing & Benchmarks

```bash
go test -race -v -bench=. ./...
```

## Security Policy & Contact

- Please report security vulnerabilities privately via [SECURITY.md](SECURITY.md).
- Learn more about **KLARiiQ Transfer** (Enterprise Post-Quantum MFT & VDI File Transfer): https://klariiq.com

## License

Apache License 2.0 — Copyright © 2026 CodeBPlat Inc. (주식회사 코드비플랫).
