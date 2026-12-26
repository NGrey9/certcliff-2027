# Contributing to CertCliff 2027

Thank you for contributing to **CertCliff 2027** — the zero-dependency MIT open-source TLS dual-cliff scanner, native MCP server, GitHub Action, and offline browser workbench for the **`15 March 2027`** CA/B Forum Ballot SC-081v3 and Chrome 164+ Root Program deadlines.

## Prerequisites

- **Node.js `>= 24.0.0`** (runs native TypeScript directly with zero runtime dependencies)
- **Git**
- *(For Browser Subpath & XSS Audit)* **Python `>= 3.10`** with **Playwright** (`pip install playwright && python -m playwright install chromium`)

## Core Engineering Principles

1. **Zero External Runtime Dependencies:** Keep `"dependencies": {}` in `package.json`. Use Node 24 built-ins (`node:crypto`, `node:fs`, `node:path`, `node:test`) and pure TypeScript/ASN.1 DER parsing so the CLI, Action, and MCP Server remain fast, offline, and auditable.
2. **Never Commit Private Keys:** All X.509 test certificates and CA chains must be generated ephemerally in RAM via `tests/helpers/x509-gen.ts`. Never commit static private key PEM material or production certificates.
3. **Exact Boundary & BigInt Accuracy:** Preserve exact day-boundary enforcement for CA/B Forum SC-081v3 (`200d`, `100d`, `47d`), Chrome 164+ `ECDSA P-256` CA OID (`1.2.840.10045.3.1.7`) detection, and `BigInt` workload/outage calculations without floating-point drift.
4. **Strict CSP & Zero Unsafe DOM Sinks in `docs/`:** Maintain the exact Strict CSP (`connect-src 'none'`), zero external CDNs, zero inline `on*` handlers or `style=` attributes, and zero raw HTML injection sinks. All links in `docs/` must remain relative (`./...`) for GitHub Pages subpath compatibility (`/certcliff-2027/`).
5. **Deterministic Exit Codes & SARIF 2.1.0 Validity:** CLI and GitHub Action must continue returning `0` (`PASS`), `2` (`CLIFF-VIOLATION`), and `1` (`ERROR`).
6. **AI-Assisted Contributions:** AI-assisted pull requests are welcome provided you have personally reviewed every line, verified security and cryptographic edge cases, passed all local checks, and noted material AI assistance in the PR description.

## Local Verification Workflow

Run all checks locally before opening a pull request:

```bash
# 1. Verify zero-dependency browser JS syntax
node --check docs/app.js

# 2. Run full Node 24 unit, X.509 PEM chain, CLI, GitHub Action & stdio MCP E2E suite
node --test ./tests/*.test.ts

# 3. Run Playwright Chromium Subpath Audit (/certcliff-2027/, 1440x900 + 390x844 + XSS probe)
python ./tests/playwright-subpath-audit.py

# 4. Run strict TypeScript typecheck (with TypeScript + @types/node available)
tsc -p tsconfig.json --noEmit
```

## Pull Request Process

1. Fork [https://github.com/NGrey9/certcliff-2027](https://github.com/NGrey9/certcliff-2027) and create a focused branch from `main`.
2. Add or update unit, CLI, MCP, or browser tests under `tests/` for every new rule, parser fix, or remediation template.
3. Ensure GitHub Actions CI passes on both `ubuntu-latest` and `windows-latest`.
4. Update `README.md`, `docs/`, or `CHANGELOG.md` for user-visible changes.

## Licensing

By contributing to CertCliff 2027, you agree that your contributions will be licensed under the [MIT License](./LICENSE).

## Security Issues

Please follow [SECURITY.md](./SECURITY.md) for private vulnerability disclosures rather than opening public issues.
