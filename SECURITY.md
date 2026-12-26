# Security Policy

## Supported Versions

Security updates are maintained for the active `1.x` release line:

| Version | Supported |
| :--- | :---: |
| `1.0.x` | Yes |
| `< 1.0.0` | No |

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities publicly in GitHub Issues, Discussions, or Pull Requests before coordinated triage is complete.

Report vulnerabilities privately through either channel:

1. **GitHub Private Vulnerability Reporting (Preferred):**
   [https://github.com/NGrey9/certcliff-2027/security/advisories/new](https://github.com/NGrey9/certcliff-2027/security/advisories/new)
2. **Direct Maintainer Security Email:**
   `nguyennhanqng123@gmail.com` (subject prefix: `[CertCliff 2027 Security]`)

Please include:
- Affected component (`src/core/cert-analyzer.ts`, `src/cli.ts`, `src/mcp-server.ts`, `src/action.ts`, `action.yml`, or `docs/`) and version or commit SHA.
- Minimal sanitized reproduction input (public certificate metadata, JSON inventory, or `cert-manager` YAML — never send private keys or production credentials) and observed vs. expected behavior.
- Potential security impact (e.g., ASN.1 DER parser crash or infinite loop, chain verification bypass, SC-081v3 / Chrome 164+ P-256 CA false negative, SARIF/HTML XSS injection, or MCP framing bug).

## Response & Remediation SLA

We follow coordinated vulnerability disclosure practices aligned with OpenSSF guidelines:

- **Initial Acknowledgement:** Within **48 hours** of report receipt.
- **Triage & Severity Classification:** Within **5 business days**, confirming reproducibility and target remediation milestone.
- **Critical Parser or Verification Bypass Bugs:** Prioritized for emergency patch release and regression test coverage within **24–72 hours** of verification.
- **Standard Coordinated Disclosure Window:** **90 calendar days** from initial report, or earlier upon mutual agreement once a verified patch and regression test are published.
- **Credit:** Reporters are credited in `CHANGELOG.md` and GitHub Security Advisories unless anonymity is requested.

## Security Architecture & Tested Invariants

CertCliff 2027 enforces the following security invariants verified in automated tests:

1. **Zero External Runtime Dependencies & 100% Offline Execution:** `"dependencies": {}` in `package.json`. X.509 parsing, ASN.1 DER OID inspection, cryptographic chain verification (`node:crypto`), SARIF 2.1.0 generation, CLI, GitHub Action, and `stdio` MCP Server execute offline with zero telemetry.
2. **Strict-CSP Browser Workbench (`docs/`):** Every HTML page enforces `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'self'; object-src 'none';` with zero external CDNs, zero inline scripts/handlers/styles, and zero unsafe DOM HTML injection sinks.
3. **XSS-Hardened Printable Boardroom Exports:** All untrusted certificate Common Names, SANs, and issuers are strictly escaped before rendering in the browser DOM or exported Printable HTML reports, verified by active Playwright XSS probes (`window.__xss === undefined`).
4. **Zero Committed Private Keys:** Static repository checks verify zero committed static private key PEM blocks; test chains (`tests/helpers/x509-gen.ts`) are generated ephemerally in memory at runtime.
5. **Deterministic CI Security Gates:** CLI and GitHub Action return strict exit codes (`0` PASS, `2` CLIFF-VIOLATION, `1` ERROR) so policy violations fail closed in pull requests.
