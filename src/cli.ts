#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  CERTCLIFF_VERSION,
  DEFAULT_CUTOFF_DATE,
  generateAutoRemediation,
  parseIsoDateStrict,
  scanPath,
  toMarkdownSummary,
  toSarifReport,
  type AuditReport,
  type RemediationTarget,
} from './core/cert-analyzer.ts';

export type OutputFormat = 'json' | 'sarif' | 'md';

export interface ParsedCliArgs {
  command: 'scan' | 'remediate' | 'help' | 'version';
  targetPath: string | null;
  format: OutputFormat;
  cutoff: string;
  referenceDate?: string;
  outPath?: string;
  automation?: string;
  acmeAri?: boolean;
  failOnWarning: boolean;
  remediateTarget: RemediationTarget;
  keyAlgorithm: 'ecdsa-p384' | 'rsa-3072';
  durationDays: number;
  email: string;
}

const HELP_TEXT = `CertCliff 2027 v${CERTCLIFF_VERSION} — TLS Dual-Cliff Scanner (15/03/2027)
CA/B Forum Ballot SC-081v3 (200d -> 100d -> 47d) + Chrome 164+/Edge ECDSA P-256 CA Distrust

USAGE:
  certcliff scan <path-or-pem-dir> [options]
  certcliff remediate <path-or-pem-dir> [options]

OPTIONS:
  --format <json|sarif|md>        Output format (default: json)
  --cutoff <YYYY-MM-DD>           Policy enforcement date (default: ${DEFAULT_CUTOFF_DATE})
                                  <2027-03-15 => 200d | 2027-03-15..2029-03-14 => 100d + P-256 CA | >=2029-03-15 => 47d
  --reference-date <ISO-DATE>     Deterministic evaluation timestamp (default: now UTC)
  --automation <mode>             Default renewal mode for PEM files (manual|cert-manager|acme-ari|caddy)
  --acme-ari                      Mark scanned PEM files as ACME ARI (RFC 9773) enabled
  --out <file>                    Write rendered report to file instead of stdout
  --fail-on-warning               Exit with code 2 on operational warnings as well as cliff violations
  --target <cert-manager|caddy|nginx|all>  Remediation output target (for remediate command)
  --key <ecdsa-p384|rsa-3072>     Target key algorithm for remediation (default: ecdsa-p384)
  --days <14..90>                 Target certificate duration in days (default: 60)
  --email <addr>                  ACME contact email for remediation snippets
  -h, --help                      Show help
  -v, --version                   Show version

EXIT CODES:
  0  PASS            All certificates comply with active SC-081v3 & Chrome 164+ policy
  2  CLIFF-VIOLATION One or more certificates breach lifetime cap, ECDSA P-256 CA, or legacy root policy
  1  ERROR           Invalid arguments, unreadable path, corrupt PEM/JSON, or invalid date
`;

export function parseCliArgs(argv: string[]): ParsedCliArgs {
  if (argv.length === 0) {
    return {
      command: 'help',
      targetPath: null,
      format: 'json',
      cutoff: DEFAULT_CUTOFF_DATE,
      failOnWarning: false,
      remediateTarget: 'all',
      keyAlgorithm: 'ecdsa-p384',
      durationDays: 60,
      email: 'sre-tls@example.com',
    };
  }

  let command: ParsedCliArgs['command'] = 'scan';
  let startIdx = 0;

  const first = argv[0]!;
  if (first === '-h' || first === '--help' || first === 'help') {
    return {
      command: 'help',
      targetPath: null,
      format: 'json',
      cutoff: DEFAULT_CUTOFF_DATE,
      failOnWarning: false,
      remediateTarget: 'all',
      keyAlgorithm: 'ecdsa-p384',
      durationDays: 60,
      email: 'sre-tls@example.com',
    };
  }
  if (first === '-v' || first === '--version' || first === 'version') {
    return {
      command: 'version',
      targetPath: null,
      format: 'json',
      cutoff: DEFAULT_CUTOFF_DATE,
      failOnWarning: false,
      remediateTarget: 'all',
      keyAlgorithm: 'ecdsa-p384',
      durationDays: 60,
      email: 'sre-tls@example.com',
    };
  }

  if (first === 'scan' || first === 'remediate') {
    command = first;
    startIdx = 1;
  } else if (first.startsWith('-')) {
    throw new Error(`Unknown command or flag "${first}". Run "certcliff --help" for usage.`);
  }

  const parsed: ParsedCliArgs = {
    command,
    targetPath: null,
    format: 'json',
    cutoff: DEFAULT_CUTOFF_DATE,
    failOnWarning: false,
    remediateTarget: 'all',
    keyAlgorithm: 'ecdsa-p384',
    durationDays: 60,
    email: 'sre-tls@example.com',
  };

  for (let i = startIdx; i < argv.length; i++) {
    const token = argv[i]!;
    const nextValue = (flag: string): string => {
      const val = argv[++i];
      if (!val || val.startsWith('--')) {
        throw new Error(`Missing value for flag "${flag}".`);
      }
      return val;
    };

    if (token === '-h' || token === '--help') {
      parsed.command = 'help';
      return parsed;
    }
    if (token === '-v' || token === '--version') {
      parsed.command = 'version';
      return parsed;
    }
    if (token === '--format' || token === '-f') {
      const val = nextValue(token).toLowerCase();
      if (val !== 'json' && val !== 'sarif' && val !== 'md') {
        throw new Error(`Invalid --format "${val}". Expected one of: json, sarif, md.`);
      }
      parsed.format = val;
    } else if (token === '--cutoff') {
      const val = nextValue(token);
      parseIsoDateStrict(val, 'cutoff');
      parsed.cutoff = val;
    } else if (token === '--reference-date') {
      const val = nextValue(token);
      parseIsoDateStrict(val, 'reference-date');
      parsed.referenceDate = val;
    } else if (token === '--out' || token === '-o') {
      parsed.outPath = nextValue(token);
    } else if (token === '--automation') {
      parsed.automation = nextValue(token);
    } else if (token === '--acme-ari') {
      parsed.acmeAri = true;
    } else if (token === '--fail-on-warning') {
      parsed.failOnWarning = true;
    } else if (token === '--target') {
      const val = nextValue(token).toLowerCase();
      if (val !== 'cert-manager' && val !== 'caddy' && val !== 'nginx' && val !== 'all') {
        throw new Error(`Invalid --target "${val}". Expected: cert-manager, caddy, nginx, or all.`);
      }
      parsed.remediateTarget = val;
    } else if (token === '--key') {
      const val = nextValue(token).toLowerCase();
      if (val !== 'ecdsa-p384' && val !== 'rsa-3072') {
        throw new Error(`Invalid --key "${val}". Expected: ecdsa-p384 or rsa-3072.`);
      }
      parsed.keyAlgorithm = val;
    } else if (token === '--days') {
      const val = Number.parseInt(nextValue(token), 10);
      if (!Number.isFinite(val) || val < 14 || val > 90) {
        throw new Error(`Invalid --days value. Expected integer between 14 and 90.`);
      }
      parsed.durationDays = val;
    } else if (token === '--email') {
      parsed.email = nextValue(token);
    } else if (token.startsWith('-')) {
      throw new Error(`Unknown option "${token}". Run "certcliff --help" for usage.`);
    } else if (!parsed.targetPath) {
      parsed.targetPath = token;
    } else {
      throw new Error(`Unexpected extra positional argument "${token}".`);
    }
  }

  return parsed;
}

export function renderReport(report: AuditReport, format: OutputFormat): string {
  if (format === 'sarif') {
    return `${JSON.stringify(toSarifReport(report), null, 2)}\n`;
  }
  if (format === 'md') {
    return `${toMarkdownSummary(report)}\n`;
  }
  return `${JSON.stringify(report, null, 2)}\n`;
}

export function runCli(
  argv: string[],
  io: { stdout: (chunk: string) => void; stderr: (chunk: string) => void } = {
    stdout: (s) => process.stdout.write(s),
    stderr: (s) => process.stderr.write(s),
  },
): number {
  try {
    const args = parseCliArgs(argv);

    if (args.command === 'help') {
      io.stdout(HELP_TEXT);
      return 0;
    }
    if (args.command === 'version') {
      io.stdout(`certcliff ${CERTCLIFF_VERSION}\n`);
      return 0;
    }

    if (!args.targetPath) {
      io.stderr(`Error: Missing <path-or-pem-dir> argument for "${args.command}". Run "certcliff --help".\n`);
      return 1;
    }

    const report = scanPath(args.targetPath, {
      cutoffDate: args.cutoff,
      referenceDate: args.referenceDate,
      automation: args.automation,
      acmeAri: args.acmeAri,
      failOnWarning: args.failOnWarning,
    });

    if (args.command === 'remediate') {
      const domains = report.certificates
        .filter((c) => !c.isCa)
        .flatMap((c) => (c.sans.length > 0 ? c.sans : [c.commonName]));
      const plan = generateAutoRemediation(domains, {
        target: args.remediateTarget,
        keyAlgorithm: args.keyAlgorithm,
        durationDays: args.durationDays,
        email: args.email,
      });

      let output = '';
      if (args.remediateTarget === 'cert-manager') {
        output = `${plan.certManagerYaml}\n`;
      } else if (args.remediateTarget === 'caddy') {
        output = `${plan.caddyfile}\n`;
      } else if (args.remediateTarget === 'nginx') {
        output = `${plan.nginxAcmeSnippet}\n`;
      } else {
        output = `${JSON.stringify(plan, null, 2)}\n`;
      }

      if (args.outPath) {
        fs.mkdirSync(path.dirname(path.resolve(args.outPath)), { recursive: true });
        fs.writeFileSync(args.outPath, output, 'utf8');
      } else {
        io.stdout(output);
      }
      return 0;
    }

    const rendered = renderReport(report, args.format);
    if (args.outPath) {
      fs.mkdirSync(path.dirname(path.resolve(args.outPath)), { recursive: true });
      fs.writeFileSync(args.outPath, rendered, 'utf8');
    } else {
      io.stdout(rendered);
    }

    return report.exitCode;
  } catch (err) {
    io.stderr(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

const isEntrypoint =
  process.argv[1] !== undefined && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isEntrypoint) {
  const code = runCli(process.argv.slice(2));
  process.exit(code);
}
