# Contributing to `klariiq-pqc`

Thank you for your interest in contributing to `klariiq-pqc`!

## Core Engineering Principle: Zero External Dependencies

`klariiq-pqc` intentionally uses **zero external Go modules** (`go.mod` must remain free of `require` directives). Keeping the cryptographic engine 100% Go standard library (`crypto/mlkem`, `crypto/ecdh`, `crypto/aes`, `crypto/cipher`, `crypto/sha256`) ensures full auditability and minimal supply-chain risk.

## Running Verification Locally

```bash
# Static checks and race tests
go vet ./...
go test -v -race -count=1 ./...

# Fuzz wire-format parsers (must never panic on malformed input)
go test -fuzz=FuzzOpenBinaryAndStream -fuzztime=10s .

# Benchmarks
go test -run='^$' -bench=. -benchmem -benchtime=1s ./...
```

## Security-Sensitive Changes

Any change touching key derivation, nonce construction, AAD binding, or wire-format framing must include unit tests covering tamper detection, truncation, and cross-context replay rejection.

All contributions are licensed under the [Apache License 2.0](LICENSE).
