# CRA-Vault Action — Zero-Egress EU CRA & AI Act GitHub Action

> **Consolidated / Superseded Notice:** For EU CRA SBOM (`CycloneDX 1.6` + `SPDX 2.3`), offline CISA KEV / ENISA EUVD scanning, Annex VII `90d vs 3,652d` retention-gap checks, and redacted secret scanning, use our **canonical #1 action**: **[`Liebreich-Software/cra-sbom-guard-action@v1`](https://github.com/Liebreich-Software/cra-sbom-guard-action)**. This repository remains unarchived for existing `@v1` workflow compatibility and legacy optional EU AI Act Art. 50 / offline Ed25519 manifest verification (maintenance only). For EU CRA Art. 14 statutory clocks (`24h/72h/14d/1M`) and OASIS CSAF 2.0 VEX, use [`Liebreich-Software/eu-cra-art14-csaf-action@v1`](https://github.com/Liebreich-Software/eu-cra-art14-csaf-action).

<p align="center">
  <img src="docs/screenshots/app-icon-512x512.png" alt="CRA-Vault by Liebreich Software" width="96" />
</p>

**Zero runtime dependencies. Zero network egress. Zero secrets required.**  
Deterministic GitHub Action (`node20`) & local CLI (`cra-vault-check`) that checks every repository against **EU Cyber Resilience Act (CRA)** and **EU AI Act Art. 50** requirements in `< 200 ms` completely offline:

1. **GitHub Actions 90-Day vs. 10-Year Annex VII Retention Gap:** Flags every `actions/upload-artifact` step below the **3,652-day (10-year)** EU CRA Annex VII / Art. 13(10) requirement (GitHub's default is 90 days and hard platform cap is 400 days — a **3,562-day compliance gap**).
2. **Multi-Ecosystem Offline CISA KEV + ENISA EUVD Scan:** Parses `package-lock.json` (v1/v2/v3), `Cargo.lock`, `go.sum`, `requirements.txt`, `poetry.lock`, `composer.lock`, `pom.xml` (XXE/DTD-safe linear parser), CycloneDX 1.4–1.6, and SPDX 2.3 against a bundled offline snapshot of **1,874 CISA KEV CVEs & 585 ENISA EUVD cross-maps** (`catalogVersion: 2026.12.29`).
3. **EU CRA Art. 14 Statutory Deadline Calculator:** Computes exact `24h` Early Warning, `72h` Notification, and `14d` Final Report UTC deadlines (live since September 11, 2026; noting manual ENISA SRP EU Login + MFA submission).
4. **EU AI Act Art. 50 Transparency Signal Check:** Detects AI SDK dependencies (`openai`, `@anthropic-ai/sdk`, `@google/genai`, `langchain`, `transformers`, `vllm`, etc.) and checks for machine-readable `AI_DISCLOSURE.json` (live since August 2, 2026; under Digital Omnibus Reg. (EU) 2026/1744, Annex III high-risk is delayed to December 2, 2027).
5. **Standalone Offline Ed25519 Manifest Verifier (`liebreich-attestation-v1`):** Verifies signed Annex VII Technical File manifests and per-file SHA-256 digests completely offline with zero cloud dependency.
6. **Native GitHub Code Scanning SARIF 2.1.0 + Job Summary:** Uploads findings directly to the GitHub Security tab with zero PR comment spam.

![CRA-Vault Overview](docs/screenshots/screenshot-1-overview.png)

---

## Quickstart (Copy-Paste GitHub Workflow — Zero Secrets!)

```yaml
name: EU CRA & AI Act Compliance Gate
on: [push, pull_request]

permissions:
  contents: read
  security-events: write # only required if uploading SARIF

jobs:
  cra-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run CRA-Vault Zero-Egress Gate
        id: cra
        uses: Liebreich-Software/cra-vault-action@v1
        with:
          path: "."
          fail-on: "none" # options: none | kev | retention-gap | ai-disclosure | any
          sarif-path: "cra-vault-report.sarif"
          report-path: "cra-vault-report.json"

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.cra.outputs.sarif_path }}
```

### Verify an Annex VII Ed25519 Manifest Offline in CI

```yaml
- name: Verify Annex VII Technical File Manifest Offline
  uses: Liebreich-Software/cra-vault-action@v1
  with:
    verify-manifest: "./annex-vii/manifest.json"
    verify-jwk: "./annex-vii/public-key.jwk.json"
    verify-bundle-dir: "./annex-vii"
```

### Run Locally via Node.js (Zero `npm install`)

```bash
node src/cli.js scan . --sarif cra-vault-report.sarif --fail-on kev
node src/cli.js verify manifest.json --jwk public-key.jwk.json --dir ./bundle
```

---

## Closing the 3,562-Day Gap: Open-Core Action vs. CRA-Vault GitHub App

This MIT-licensed Action gives every engineering team free offline detection and SARIF reporting. When your organization needs **10-year immutable WORM Object Lock storage**, org-wide **EU CRA Art. 14 countdowns**, and **Ed25519-signed Annex VII Technical File ZIPs** that survive GitHub's 400-day artifact purge ceiling, upgrade seamlessly to the **CRA-Vault GitHub App** (billed via **GitHub Marketplace Merchant of Record** on your existing GitHub corporate invoice — **30-day read-only Annex VII ZIP export retained on cancel**):

| Capability | `cra-vault-action` (MIT · Free) | VS Code `SBOM & CRA Guard` (Free Core / `$29` Team) | `CRA-Vault` GitHub App (`$0` / `$149` / `$249` / `$499/mo`) |
|---|---|---|---|
| 7 Lockfiles + CycloneDX / SPDX + Offline KEV/EUVD | Included | Included (`<200 ms` in IDE) | Org-wide across all repos |
| 90d vs 3,652d Workflow Retention Gap Detection | Included | Included | Org-wide + Silent-on-Green Check Runs |
| SARIF 2.1.0 + Job Summary | Included | Team/Org export | Org dashboard + CWE-1236 CSV |
| **10-Year Immutable WORM Object Lock Vault** | — | — | **Pro (`$149/mo`) · Business (`$249/mo`) · OEM (`$499/mo`)** |
| **Ed25519-Signed Annex VII Technical File ZIP** | Offline verifier | — | **Business (`$249/mo`) · OEM (`$499/mo`)** |
| **Org-Wide EU CRA Art. 14 & AI Act Art. 50 Ledger** | Per-run check | IDE countdown | **Pro / Business / OEM** |

- **CRA-Vault GitHub App & Architecture:** https://liebreichsoftware.com/apps/cra-vault-github/ · https://liebreichsoftware.com/cra-vault/
- **Free Online CRA-Vault Tool:** https://liebreichsoftware.com/tools/cra-vault/
- **VS Code / Cursor / Windsurf Offline Extension:** https://liebreichsoftware.com/apps/sbom-cra-guard/ · [Liebreich-Software/vscode-sbom-cra-guard](https://github.com/Liebreich-Software/vscode-sbom-cra-guard)

---

## Screenshots (CRA-Vault Ecosystem)

| 90-Day vs. 10-Year Annex VII Gap | Art. 14 Statutory Clocks |
|---|---|
| ![Retention Gap](docs/screenshots/screenshot-3-retention-gap.png) | ![Art. 14 Clocks](docs/screenshots/screenshot-2-art14-clocks.png) |

| EU AI Act Art. 50 Scanner | Annex VII Offline Proof & CFO Summary |
|---|---|
| ![AI Act Art. 50](docs/screenshots/screenshot-4-ai-act-art50.png) | ![Annex VII CFO](docs/screenshots/screenshot-5-annex7-cfo.png) |

---

## Inputs & Outputs

| Input | Default | Description |
|---|---|---|
| `path` | `.` | Workspace directory to scan |
| `fail-on` | `none` | Exit non-zero condition: `none`, `kev`, `retention-gap`, `ai-disclosure`, or `any` |
| `sarif-path` | `cra-vault-report.sarif` | SARIF 2.1.0 output path (empty disables) |
| `report-path` | `cra-vault-report.json` | JSON report output path (empty disables) |
| `art14-awareness-timestamp` | `""` | Optional ISO-8601 UTC timestamp for Art. 14 24h/72h/14d deadlines |
| `include-product-watch` | `false` | Include informational single-token product hints |
| `verify-manifest` | `""` | Switch to offline Ed25519 verification mode for a `manifest.json` |
| `verify-jwk` / `verify-jwks` | `""` | Pinned Ed25519 public key file(s) for manifest verification |
| `verify-bundle-dir` | `""` | Extracted Annex VII folder for per-file SHA-256 verification |

Outputs: `status`, `packages_count`, `kev_matches`, `retention_gaps`, `ai_sdks_found`, `security_policy_present`, `sarif_path`, `report_path`, `manifest_valid`.

---

## Honest Legal & Technical Notice

Deterministic technical software tool only. Not legal advice (§ 2 RDG), not a Conformity Assessment / Notified Body under EU Regulation 2024/2847 (Cyber Resilience Act), and independent of ENISA. Pure non-commercial open-source maintainers are exempt from manufacturer obligations under EU CRA Art. 2(5) and Recital 18. Offline CISA KEV metadata stores vendor/product pairs rather than SemVer ranges, so alias matches are explicitly labeled `exact_alias_verify_version` for human version confirmation.
