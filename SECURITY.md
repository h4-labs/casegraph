# Security Policy

Do not open public GitHub issues for vulnerabilities in `casegraph`.

Report security issues privately using GitHub Security Advisories on this repository (`Security` -> `Advisories` -> `Report a vulnerability`). Include the version or commit SHA, reproduction steps using synthetic fixtures, and impact.

## Design Boundaries

- `casegraph` invokes external CLI skills with `exec.CommandContext` and explicit argv slices (no shell evaluation).
- Raw credential values emitted by secret scanners are hashed to 12-hex SHA-256 prefixes and discarded before SQLite insertion.
- The embedded web console binds to `127.0.0.1` by default, checks the `Host` header against DNS rebinding, sets `Content-Security-Policy: default-src 'self'`, and renders dynamic values via DOM text nodes rather than HTML injection.
- Never commit private case databases (`*.db`), raw evidence files, or real credentials to this repository.
