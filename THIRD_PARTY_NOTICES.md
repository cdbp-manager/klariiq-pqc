Third-Party Algorithm Specification Attributions
================================================

`klariiq-pqc` is licensed under the Apache License, Version 2.0 (Copyright 2026 CODEBPLAT Inc.)
and has zero external Go module dependencies (`go.mod` uses the Go standard library exclusively).

The pure-Go KpqC subpackages under `kpqc/` are clean-room Go ports derived from the official
MIT-licensed Korean Post-Quantum Cryptography (KpqC) reference implementations, verified
bit-for-bit against all 600 official NIST-format KAT vectors (100 per parameter set):

1. SMAUG-T (`kpqc/smaugt`, SMAUG-T v1.1.1 — Mode 1 / Mode 3 / Mode 5)
   Source: https://github.com/CryptoLabInc/SMAUG-T
   License: MIT License
   Copyright (c) 2026 Team SMAUG-T

2. NTRU+ (`kpqc/ntruplus`, NTRU+768 / NTRU+864 / NTRU+1152)
   Source: https://github.com/ntruplus/ntruplus
   License: MIT License
   Copyright (c) 2024-2026 NTRU+ TEAM (https://www.ntruplus.org/)
