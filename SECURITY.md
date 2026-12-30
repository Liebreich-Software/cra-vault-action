# Security Policy — `cra-vault-action`

## Zero-Egress Architecture
`cra-vault-action` executes **100% locally** inside your GitHub Actions runner or local Node.js runtime:
- **0 runtime npm dependencies** (`dependencies: {}`)
- **0 outbound network calls** (no `http`, `https`, `net`, `tls`, `dns`, `fetch`, or `child_process` imports in `src/`)
- **0 telemetry or analytics**
- **Input hardening:** Strict `5 MiB` per-file ceiling, linear `O(n)` parsers (ReDoS-safe), XML `<!DOCTYPE`/`<!ENTITY` rejection in `pom.xml` (XXE-safe), symlink-escape containment in offline manifest verification, and delimiter-safe `$GITHUB_OUTPUT` encoding.

## Reporting a Vulnerability
Please report security issues privately via email:
- **Email:** `support@liebreichsoftware.com`
- **Subject:** `[SECURITY] cra-vault-action`
- **Target initial acknowledgement:** within 2 business days (Mon–Fri, CET/CEST).

Please do not disclose unpatched vulnerabilities in public GitHub issues.
