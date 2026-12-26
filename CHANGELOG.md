# Changelog

All notable changes to **CertCliff 2027** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.1] - 2026-12-26

### Added
- Wired live **Polar.sh** Merchant of Record USD checkout links into `docs/index.html` and `README.md` for **Indie Pro (`$39` one-time)** and **Team CI Pack (`$129` one-time)** with instant **License Key** + **`certcliff-2027-pro-v1.0.0.zip`** (`84,680 B`, SHA-256 `3581af610276d80431b0e7cbd79bedc90f5af35ec0c9f50f4fd724d56a88b7b6`) & `.sha256` delivery (90-day SC-081v3 migration playbook & Helm/`cert-manager`/Terraform/Org CI templates).
- Added static security & Polar.sh link hygiene assertions to `tests/playwright-subpath-audit.py` verifying zero `pro-pack/` leakage into the public MIT repository.

## [1.0.0] - 2026-12-26

### Added
- **Zero-Dependency TLS Dual-Cliff Core Engine (`src/core/cert-analyzer.ts`):**
  - Offline X.509 PEM & multi-certificate `fullchain.pem` analysis via Node 24 `node:crypto.X509Certificate` and a zero-dependency ASN.1 DER TLV inspector.
  - Exact CA/Browser Forum Ballot SC-081v3 lifetime threshold enforcement (`200d`, `100d` effective `2027-03-15`, `47d` effective `2029-03-15`) across PEM chains, JSON fleet inventories, and Kubernetes `cert-manager.io/v1` `Certificate` YAML manifests.
  - Chrome 164+ & Microsoft Edge Root Program detection for `ECDSA P-256` (`secp256r1`, OID `1.2.840.10045.3.1.7`) CA/intermediate keys and legacy distrusted Root CA hierarchies, plus cryptographic parent/child chain signature verification (`checkIssued` + `verify`), weak RSA/signature/SAN/wildcard checks, and manual renewal / missing ACME ARI (RFC 9773) diagnostics.
  - Exact `BigInt` annual renewal workload, SRE labor hours, and 2027 outage exposure calculator.
  - Deterministic **JSON**, **SARIF 2.1.0**, and **GitHub Actions Summary Markdown** exporters plus 1-click Auto-Remediation generators for Kubernetes `cert-manager`, Caddy (`Caddyfile`), and Nginx + `acme.sh` (`ECDSA P-384` / `RSA-3072` + 60-day ACME ARI).
- **Zero-Dependency CLI (`src/cli.ts`) & GitHub Action (`action.yml`, `src/action.ts`):**
  - `scan` and `remediate` CLI commands with deterministic CI exit codes (`0` PASS, `2` CLIFF-VIOLATION, `1` ERROR).
  - Native `node24` GitHub Action (`uses: NGrey9/certcliff-2027@v1`) writing `GITHUB_OUTPUT` metrics and `GITHUB_STEP_SUMMARY` reports.
- **Native `stdio` MCP Server (`src/mcp-server.ts`):**
  - JSON-RPC 2.0 server supporting both NDJSON and `Content-Length` framing with 3 tools: `certcliff_audit_pem`, `certcliff_check_inventory`, and `certcliff_generate_acme_plan`.
- **Zero-Install Offline Browser Workbench (`docs/`):**
  - Strict CSP (`connect-src 'none'`), zero external CDNs, zero unsafe DOM injection sinks, pure-JS ASN.1 DER PEM parser, 3 realistic enterprise fleet presets, `BigInt` risk calculator, 1-click Auto-Fix tabs, and XSS-escaped Printable Boardroom HTML / JSON / SARIF exports.
  - Legal & compliance pages (`docs/privacy.html`, `docs/terms.html`, `docs/refund.html`), `docs/favicon.svg`, and `docs/.nojekyll` configured for GitHub Pages (`https://ngrey9.github.io/certcliff-2027/`).
- **OpenSSF Governance, CI & Automated Verification:**
  - Ephemeral in-memory X.509 v3 test generator (`tests/helpers/x509-gen.ts`), Node 24 unit/CLI/Action/MCP E2E test suite, and Playwright Chromium Subpath & XSS Audit (`tests/playwright-subpath-audit.py`).
  - Cross-platform GitHub Actions CI (`.github/workflows/ci.yml` on `ubuntu-latest` and `windows-latest`), MIT `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `.gitignore`, and `.gitattributes`.
