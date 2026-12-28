# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `klariiq-pqc`, please **do not** open a public GitHub issue.
Instead, report it privately to:

- Email: `manager@codebplat.co.kr`
- Website: https://klariiq.com/contact.html

Please include reproduction steps and impact details. We will acknowledge receipt promptly and coordinate responsible disclosure.

## Scope & Operational Notes

- Never commit `pqc_priv.json` or any private key material to version control.
- Always enforce strict file permissions (`chmod 0600`) on private keys.
- Use unique associated authenticated data (`aad`) per domain/record to prevent cross-context ciphertext substitution.
