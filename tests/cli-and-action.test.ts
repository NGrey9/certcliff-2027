import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { buildSignedChainPem } from './helpers/x509-gen.ts';

const ROOT = path.resolve('.');
const CLI_PATH = path.join(ROOT, 'src', 'cli.ts');
const ACTION_PATH = path.join(ROOT, 'src', 'action.ts');
const REF_DATE = '2026-12-26T12:00:00.000Z';

function runNode(scriptPath: string, args: string[], env: Record<string, string> = {}) {
  return spawnSync(process.execPath, [scriptPath, ...args], {
    cwd: ROOT,
    encoding: 'utf8',
    env: { ...process.env, ...env },
  });
}

test('CLI exit code 0 (PASS), 2 (CLIFF-VIOLATION), 1 (ERROR) with json|sarif|md formats', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'certcliff-cli-'));
  try {
    // 1. PASS case (exit code 0) on clean 60-day ACME fleet
    const passRes = runNode(CLI_PATH, [
      'scan',
      'samples/acme-ready-fleet.json',
      '--format',
      'json',
      '--cutoff',
      '2027-03-15',
      '--reference-date',
      REF_DATE,
    ]);
    assert.equal(passRes.status, 0, passRes.stderr);
    const passJson = JSON.parse(passRes.stdout);
    assert.equal(passJson.status, 'PASS');
    assert.equal(passJson.score, 100);

    // 2. CLIFF-VIOLATION case (exit code 2) on real ephemeral P-256 CA + 150-day PEM file
    const badChain = buildSignedChainPem({
      caKeySpec: 'ec-p256',
      leafKeySpec: 'ec-p384',
      leafDays: 150,
      leafCn: 'ci-blocked.example.com',
      caCn: 'P-256 Legacy CA',
    });
    const badPemPath = path.join(tmpDir, 'fullchain.pem');
    fs.writeFileSync(badPemPath, badChain.fullchainPem, 'utf8');

    const sarifOut = path.join(tmpDir, 'out.sarif.json');
    const violSarif = runNode(CLI_PATH, [
      'scan',
      badPemPath,
      '--format',
      'sarif',
      '--cutoff',
      '2027-03-15',
      '--reference-date',
      REF_DATE,
      '--out',
      sarifOut,
    ]);
    assert.equal(violSarif.status, 2);
    const sarifDoc = JSON.parse(fs.readFileSync(sarifOut, 'utf8'));
    assert.equal(sarifDoc.version, '2.1.0');
    assert.ok(sarifDoc.runs[0].results.some((r: { ruleId: string }) => r.ruleId === 'CC-CHROME164-P256-CA'));
    assert.ok(sarifDoc.runs[0].results.some((r: { ruleId: string }) => r.ruleId === 'CC-SC081-100D'));

    // 3. Markdown output format
    const violMd = runNode(CLI_PATH, [
      'scan',
      badPemPath,
      '--format',
      'md',
      '--cutoff',
      '2027-03-15',
      '--reference-date',
      REF_DATE,
    ]);
    assert.equal(violMd.status, 2);
    assert.ok(violMd.stdout.includes('CLIFF VIOLATION'));
    assert.ok(violMd.stdout.includes('ci-blocked.example.com'));

    // 4. Remediate subcommand
    const remRes = runNode(CLI_PATH, [
      'remediate',
      badPemPath,
      '--target',
      'cert-manager',
      '--key',
      'ecdsa-p384',
      '--days',
      '60',
    ]);
    assert.equal(remRes.status, 0);
    assert.ok(remRes.stdout.includes('duration: 1440h'));
    assert.ok(remRes.stdout.includes('size: 384'));

    // 5. ERROR cases (exit code 1): missing path, invalid cutoff, corrupt PEM
    const missingErr = runNode(CLI_PATH, ['scan', path.join(tmpDir, 'does-not-exist.pem')]);
    assert.equal(missingErr.status, 1);
    assert.ok(missingErr.stderr.includes('Error:'));

    const badDateErr = runNode(CLI_PATH, ['scan', 'samples/acme-ready-fleet.json', '--cutoff', '2027-02-31']);
    assert.equal(badDateErr.status, 1);

    const corruptPemPath = path.join(tmpDir, 'corrupt.pem');
    fs.writeFileSync(corruptPemPath, '-----BEGIN CERTIFICATE-----\nNOT_VALID_BASE64!!!\n-----END CERTIFICATE-----\n');
    const corruptErr = runNode(CLI_PATH, ['scan', corruptPemPath]);
    assert.equal(corruptErr.status, 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('GitHub Action runner writes GITHUB_OUTPUT, GITHUB_STEP_SUMMARY and enforces exit codes 0 and 2', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'certcliff-action-'));
  try {
    const ghOutputPass = path.join(tmpDir, 'gh-output-pass.txt');
    const ghSummaryPass = path.join(tmpDir, 'gh-summary-pass.md');
    const reportPass = path.join(tmpDir, 'pass.sarif.json');

    const passAct = runNode(ACTION_PATH, [], {
      'INPUT_TARGET-PATH': 'samples/acme-ready-fleet.json',
      INPUT_CUTOFF: '2027-03-15',
      INPUT_FORMAT: 'sarif',
      'INPUT_OUTPUT-PATH': reportPass,
      'INPUT_FAIL-ON-CLIFF': 'true',
      'INPUT_REFERENCE-DATE': REF_DATE,
      GITHUB_OUTPUT: ghOutputPass,
      GITHUB_STEP_SUMMARY: ghSummaryPass,
    });
    assert.equal(passAct.status, 0, passAct.stderr);
    const outText = fs.readFileSync(ghOutputPass, 'utf8');
    assert.ok(outText.includes('status=PASS'));
    assert.ok(outText.includes('score=100'));
    assert.ok(fs.readFileSync(ghSummaryPass, 'utf8').includes('CertCliff 2027'));

    const ghOutputFail = path.join(tmpDir, 'gh-output-fail.txt');
    const ghSummaryFail = path.join(tmpDir, 'gh-summary-fail.md');
    const reportFail = path.join(tmpDir, 'fail.sarif.json');

    const failAct = runNode(ACTION_PATH, [], {
      'INPUT_TARGET-PATH': 'samples/k8s-cert-manager-legacy.yaml',
      INPUT_CUTOFF: '2027-03-15',
      INPUT_FORMAT: 'sarif',
      'INPUT_OUTPUT-PATH': reportFail,
      'INPUT_FAIL-ON-CLIFF': 'true',
      'INPUT_REFERENCE-DATE': REF_DATE,
      GITHUB_OUTPUT: ghOutputFail,
      GITHUB_STEP_SUMMARY: ghSummaryFail,
    });
    assert.equal(failAct.status, 2);
    const failOutText = fs.readFileSync(ghOutputFail, 'utf8');
    assert.ok(failOutText.includes('status=CLIFF_VIOLATION'));
    assert.ok(failOutText.includes('violation-count=1'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
