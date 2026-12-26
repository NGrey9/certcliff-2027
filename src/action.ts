#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  DEFAULT_CUTOFF_DATE,
  scanPath,
  toMarkdownSummary,
  toSarifReport,
} from './core/cert-analyzer.ts';

function readInput(name: string, fallback: string): string {
  const envKey = `INPUT_${name.toUpperCase()}`;
  const envKeyUnderscore = `INPUT_${name.toUpperCase().replace(/-/g, '_')}`;
  const raw = process.env[envKey] ?? process.env[envKeyUnderscore];
  return raw !== undefined && raw.trim() !== '' ? raw.trim() : fallback;
}

function appendOutput(outputFile: string | undefined, key: string, value: string): void {
  if (!outputFile) return;
  const safeVal = value.replace(/\r?\n/g, ' ');
  fs.appendFileSync(outputFile, `${key}=${safeVal}\n`, 'utf8');
}

export function runGitHubAction(): number {
  try {
    const targetPath = readInput('target-path', '.');
    const cutoff = readInput('cutoff', DEFAULT_CUTOFF_DATE);
    const format = readInput('format', 'sarif').toLowerCase();
    const outputPath = readInput('output-path', 'certcliff-report.sarif.json');
    const failOnCliff = readInput('fail-on-cliff', 'true').toLowerCase() !== 'false';
    const failOnWarning = readInput('fail-on-warning', 'false').toLowerCase() === 'true';
    const writeStepSummary = readInput('write-step-summary', 'true').toLowerCase() !== 'false';
    const referenceDate = readInput('reference-date', '');

    const report = scanPath(targetPath, {
      cutoffDate: cutoff,
      referenceDate: referenceDate || undefined,
      failOnWarning,
    });

    const rendered =
      format === 'sarif'
        ? `${JSON.stringify(toSarifReport(report), null, 2)}\n`
        : format === 'md'
          ? `${toMarkdownSummary(report)}\n`
          : `${JSON.stringify(report, null, 2)}\n`;

    const resolvedOut = path.resolve(outputPath);
    fs.mkdirSync(path.dirname(resolvedOut), { recursive: true });
    fs.writeFileSync(resolvedOut, rendered, 'utf8');

    const summaryPath = process.env.GITHUB_STEP_SUMMARY;
    if (writeStepSummary && summaryPath) {
      fs.appendFileSync(summaryPath, `${toMarkdownSummary(report)}\n`, 'utf8');
    }

    const ghOutput = process.env.GITHUB_OUTPUT;
    appendOutput(ghOutput, 'status', report.status);
    appendOutput(ghOutput, 'score', String(report.score));
    appendOutput(ghOutput, 'total-certs', String(report.summary.totalCertificates));
    appendOutput(ghOutput, 'violation-count', String(report.summary.cliffViolationCount));
    appendOutput(ghOutput, 'p256-ca-count', String(report.summary.p256CaViolations));
    appendOutput(ghOutput, 'lifetime-violation-count', String(report.summary.lifetimeViolations100d));
    appendOutput(ghOutput, 'report-path', resolvedOut);

    process.stdout.write(
      `CertCliff 2027: status=${report.status} score=${report.score}/100 certs=${report.summary.totalCertificates} cliffViolations=${report.summary.cliffViolationCount} p256Ca=${report.summary.p256CaViolations} report=${resolvedOut}\n`,
    );

    if (report.exitCode === 2 && failOnCliff) {
      return 2;
    }
    return 0;
  } catch (err) {
    process.stderr.write(`::error::CertCliff 2027 action failed: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }
}

const isEntrypoint =
  process.argv[1] !== undefined && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isEntrypoint) {
  const code = runGitHubAction();
  process.exit(code);
}
