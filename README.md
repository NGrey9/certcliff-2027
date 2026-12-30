# CertCliff 2027

**Zero-dependency TLS Dual-Cliff Scanner, Native MCP Server, GitHub Action & Zero-Install Browser Workbench** built for the hard **`15 March 2027`** WebPKI transition:

- **Repository:** [https://github.com/NGrey9/certcliff-2027](https://github.com/NGrey9/certcliff-2027)
- **Live Zero-Install Browser Workbench (100% Offline Strict CSP):** [https://ngrey9.github.io/certcliff-2027/](https://ngrey9.github.io/certcliff-2027/)

1. **CA/Browser Forum Ballot SC-081v3:** Maximum public TLS certificate validity & DCV reuse drops from `200 days` &rarr; **`100 days` on `15/03/2027`** &rarr; **`47 days` on `15/03/2029`**.
2. **Chrome 164+ & Microsoft Edge Root Program Policy:** Starting **`2027-03-15 00:00:00 UTC`**, Chrome and Edge distrust TLS chains containing CA or intermediate certificates backed by **`ECDSA P-256` (`secp256r1`, OID `1.2.840.10045.3.1.7`)** keys, alongside legacy distrusted Root CA hierarchies.

> **Architecture:** Pure TypeScript on **Node 24** (`node:crypto` `X509Certificate` + pure ASN.1 DER OID inspector), **`0` external runtime dependencies**, **`0` required network access**, **MIT Open Core**, plus live commercial USD checkouts via **Polar.sh** (Merchant of Record) for **[Indie Pro (`$39`)](https://buy.polar.sh/polar_cl_MEMuHSn6WPp6FbUtZcr0HiwLJ9Tx3j2Ts3VmF4XzAHy)** & **[Team CI Pack (`$129`)](https://buy.polar.sh/polar_cl_6Gcbn4eWT1eNlTLQfqzgjVDH1lkpUSIHwB7PO0ttGcM)** (instant License Key + `certcliff-2027-pro-v1.0.0.zip` `84,680 B` & `.sha256`) or fixed-price B2B delivery through [VeriStack Studio](https://ngrey9.github.io/veristack-studio/#services).

---

## Key Capabilities

- **Local X.509 PEM & Chain Analysis (`src/core/cert-analyzer.ts`):**
  - Parses single and multi-cert `fullchain.pem` bundles offline via `node:crypto.X509Certificate` and a zero-dependency ASN.1 DER TLV inspector.
  - Cryptographically links parent/child chain certificates (`checkIssued` + `verify`), flags **`ECDSA P-256` (`1.2.840.10045.3.1.7`)** intermediate/root CAs, legacy distrusted Root CAs, weak keys (`RSA < 2048`, `secp256k1`), weak signatures (`SHA-1`/`MD5`), missing SANs, wildcards (`DNS-01` requirement), and manual renewal / missing ACME ARI (RFC 9773) risk.
  - Evaluates exact certificate validity against all 3 CA/B Forum SC-081v3 thresholds (`200d`, **`100d`**, **`47d`**) as well as JSON inventories and Kubernetes `cert-manager.io/v1` `Certificate` YAML manifests.
  - Computes exact **`BigInt`** annual renewal workload, SRE labor hours, and 2027 outage risk exposure.
  - Exports **JSON Audit Report**, **SARIF 2.1.0**, **GitHub Actions Summary Markdown**, and **1-Click Auto-Remediation Configs** (`cert-manager` Kubernetes YAML, Caddy `Caddyfile`, Nginx + `acme.sh` switching to `ECDSA P-384` / `RSA-3072` + 60-day ACME ARI).
- **Zero-Dependency CLI (`src/cli.ts`):**
  - Deterministic exit codes: **`0`** (`PASS`), **`2`** (`CLIFF-VIOLATION`), **`1`** (`ERROR`).
- **Native `stdio` MCP Server (`src/mcp-server.ts`):**
  - JSON-RPC 2.0 over `stdio` (NDJSON & `Content-Length` framing) exposing 3 tools:
    - `certcliff_audit_pem`
    - `certcliff_check_inventory`
    - `certcliff_generate_acme_plan`
- **GitHub Action (`action.yml` + `src/action.ts`):**
  - Drop-in `uses: NGrey9/certcliff-2027@v1` running natively on `node24` to block PRs introducing `>100-day` durations or Chrome 164+ distrusted CA chains, posting formatted summaries to `GITHUB_STEP_SUMMARY`.
- **Zero-Install Interactive Browser Workbench (`docs/`):**
  - Hosted at [https://ngrey9.github.io/certcliff-2027/](https://ngrey9.github.io/certcliff-2027/) — 100% client-side, **Strict CSP** (`connect-src 'none'`), `0` CDN, `0` unsafe DOM injection sinks, `0` inline scripts or styles, 3 realistic enterprise presets, client-side PEM ASN.1 DER parser, `BigInt` calculator, 1-click Auto-Fix YAML tabs, and 100% XSS-escaped Printable Boardroom HTML / JSON / SARIF exports.

---

## Quick Start (Node 24+)

```bash
# 1. Scan a JSON certificate inventory (exits 2 on cliff violation)
node src/cli.ts scan ./samples/legacy-fleet.json --format md --cutoff 2027-03-15

# 2. Scan an ACME 60-day ready fleet (exits 0 PASS)
node src/cli.ts scan ./samples/acme-ready-fleet.json --format json --cutoff 2027-03-15

# 3. Export SARIF 2.1.0 for GitHub Code Scanning
node src/cli.ts scan ./samples --format sarif --cutoff 2027-03-15 --out certcliff.sarif.json

# 4. Generate Kubernetes cert-manager Auto-Remediation YAML (ECDSA P-384, 60-day, ACME ARI)
node src/cli.ts remediate ./samples/legacy-fleet.json --target cert-manager --key ecdsa-p384 --days 60

# 5. Start the native stdio MCP Server (Cursor / Claude Code / VS Code)
node src/mcp-server.ts
```

### GitHub Action Example

```yaml
name: TLS 2027 Cliff Gate
on: [pull_request, push]

permissions:
  contents: read

jobs:
  certcliff:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Audit TLS Certificates & cert-manager Manifests
        uses: NGrey9/certcliff-2027@v1
        with:
          target-path: ./samples/acme-ready-fleet.json
          cutoff: '2027-03-15'
          format: sarif
          output-path: certcliff.sarif.json
          fail-on-cliff: 'true'
```

### MCP Client Configuration (Cursor / Claude Code)

```json
{
  "mcpServers": {
    "certcliff-2027": {
      "command": "node",
      "args": ["./src/mcp-server.ts"]
    }
  }
}
```

---

## Verification & Testing

```bash
# 1. Run full Node 24 unit, boundary, X.509 PEM chain, CLI, Action & MCP stdio E2E test suite
node --test ./tests/*.test.ts

# 2. Run Playwright Chromium Subpath Audit (/certcliff-2027/, 1440x900 + 390x844 + XSS probe + Strict CSP/DOM hygiene)
python ./tests/playwright-subpath-audit.py

# 3. Run strict TypeScript typecheck (requires TypeScript + @types/node)
tsc -p tsconfig.json --noEmit
```

---

## Licensing, Governance & Commercial Tiers (Live Polar.sh USD Checkout)

- **Open Core (`$0`):** MIT Licensed ([LICENSE](./LICENSE)) — CLI, MCP Server, GitHub Action, and offline browser workbench ([https://ngrey9.github.io/certcliff-2027/](https://ngrey9.github.io/certcliff-2027/)).
- **Indie Pro (`$39 USD` one-time via Polar.sh MoR):** [Buy Indie Pro — $39 USD on Polar.sh](https://buy.polar.sh/polar_cl_MEMuHSn6WPp6FbUtZcr0HiwLJ9Tx3j2Ts3VmF4XzAHy) — instant **License Key** + deterministic **`certcliff-2027-pro-v1.0.0.zip`** (`84,680 B`) & **`.sha256`** download (90-day SC-081v3 migration playbook + Helm/`cert-manager`/Terraform/Caddy ACME ARI IaC templates).
- **Team CI Pack (`$129 USD` one-time, unlimited seats, via Polar.sh MoR):** [Buy Team CI Pack — $129 USD on Polar.sh](https://buy.polar.sh/polar_cl_6Gcbn4eWT1eNlTLQfqzgjVDH1lkpUSIHwB7PO0ttGcM) — instant organization **License Key** + **`certcliff-2027-pro-v1.0.0.zip`** (`84,680 B`) & **`.sha256`**, org-wide GitHub Actions SARIF CI gate templates, Helm/Terraform/Caddy migration packs, and VAT/GST invoice.
- **Commercial Archive Integrity (`certcliff-2027-pro-v1.0.0.zip`):** Paid Pro Pack templates are delivered exclusively through Polar.sh File Download Benefit (kept separate from this public MIT repository). Verify your downloaded archive offline against SHA-256 `3581af610276d80431b0e7cbd79bedc90f5af35ec0c9f50f4fd724d56a88b7b6` (`84,680 B`). Covered by our [14-Day Refund Policy](./docs/refund.html).
- **Enterprise TLS Cliff Migration Sprints & Commercial Inquiries:** Fixed-price engineering delivery and commercial licensing requests via [VeriStack Studio](https://ngrey9.github.io/veristack-studio/#services).

---

## VeriStack Studio — 8 Active Official MCP Registry Servers

**CertCliff 2027** (`io.github.NGrey9/certcliff-2027` · `ghcr.io/ngrey9/certcliff-2027:v1.0.1`) is part of the **[VeriStack Studio](https://ngrey9.github.io/veristack-studio/)** zero-dependency, Strict-CSP offline ecosystem (`8` active Official MCP Registry servers, `0` telemetry):

| Server | Focus | Live Workbench | Official MCP Registry |
| :--- | :--- | :--- | :--- |
| **BurnClamp (`$9–$39`)** | AI Agent & MCP FinOps · `BigInt` Micro-USD · Bloat X-Ray | [ngrey9.github.io/burnclamp/](https://ngrey9.github.io/burnclamp/) | `io.github.NGrey9/burnclamp` |
| **PinFence (`$9–$39`)** | MCP Tool-Poisoning · `O(n)` Tag-Block Decoder · `mcp.lock.json` | [ngrey9.github.io/pinfence/](https://ngrey9.github.io/pinfence/) | `io.github.NGrey9/pinfence` |
| **HookGuard (`$9–$39`)** | 7-Scheme RFC 4231 HMAC Verifier · `20->100` Loopback Chaos | [ngrey9.github.io/hookguard/](https://ngrey9.github.io/hookguard/) | `io.github.NGrey9/hookguard` |
| **RowFence (`$9–$39`)** | 12 Postgres/Supabase RLS Rules · 4×4 Matrix · pgTAP Gen | [ngrey9.github.io/rowfence/](https://ngrey9.github.io/rowfence/) | `io.github.NGrey9/rowfence` |

Save `$48` (`$97` value -> `$49 USD` one-time) with the **[VeriStack MCP Security + FinOps All-in-One Bundle (Polar.sh)](https://buy.polar.sh/polar_cl_TrhWQPsqLPKw417NECe9P3SpXUyCEUv7LlsAE1LO8fC)** (BurnClamp Team `$39` + PinFence SecOps `$39` + DataExit Starter `$19`) or browse all 8 servers at **[VeriStack Studio](https://ngrey9.github.io/veristack-studio/)**.

Project governance & legal documentation: [Security Policy](./SECURITY.md) · [Contributing](./CONTRIBUTING.md) · [Changelog](./CHANGELOG.md) · [Privacy Policy](./docs/privacy.html) · [Terms of Service](./docs/terms.html) · [14-Day Refund Policy](./docs/refund.html).
