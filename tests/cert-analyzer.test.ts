import assert from 'node:assert/strict';
import path from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import {
  CRYPTO_OIDS,
  analyzeInventoryEntries,
  analyzePemCertificates,
  buildAuditReport,
  calculateWorkloadImpact,
  formatCentsToUsd,
  generateAutoRemediation,
  parseCertManagerYaml,
  scanPath,
  toMarkdownSummary,
  toSarifReport,
} from '../src/core/cert-analyzer.ts';
import { buildSignedChainPem, createEphemeralX509Pem, generateEphemeralKeyPair } from './helpers/x509-gen.ts';

const REFERENCE_DATE = '2026-12-26T12:00:00.000Z';

test('SC-081v3 exact boundary days (47, 48, 99, 100, 101, 200, 201, 398) on real X.509 PEMs', () => {
  const cases: Array<{
    days: number;
    cutoff: string;
    expectedExit: 0 | 2;
    expectedRule?: string;
  }> = [
    { days: 47, cutoff: '2029-03-15', expectedExit: 0 },
    { days: 48, cutoff: '2029-03-15', expectedExit: 2, expectedRule: 'CC-SC081-47D' },
    { days: 99, cutoff: '2027-03-15', expectedExit: 0 },
    { days: 100, cutoff: '2027-03-15', expectedExit: 0 },
    { days: 101, cutoff: '2027-03-15', expectedExit: 2, expectedRule: 'CC-SC081-100D' },
    { days: 200, cutoff: '2027-03-15', expectedExit: 2, expectedRule: 'CC-SC081-100D' },
    { days: 200, cutoff: '2026-06-01', expectedExit: 0 },
    { days: 201, cutoff: '2026-06-01', expectedExit: 2, expectedRule: 'CC-SC081-200D' },
    { days: 398, cutoff: '2027-03-15', expectedExit: 2, expectedRule: 'CC-SC081-200D' },
  ];

  for (const tc of cases) {
    const chain = buildSignedChainPem({
      caKeySpec: 'ec-p384',
      leafKeySpec: 'ec-p384',
      leafDays: tc.days,
      leafCn: `days-${tc.days}.boundary.example`,
      caCn: 'Modern P-384 Intermediate CA',
      notBefore: new Date('2026-12-20T00:00:00.000Z'),
    });

    const certs = analyzePemCertificates(chain.fullchainPem, {
      cutoffDate: tc.cutoff,
      referenceDate: REFERENCE_DATE,
      automation: 'cert-manager',
      acmeAri: true,
    });
    const report = buildAuditReport(certs, {
      cutoffDate: tc.cutoff,
      referenceDate: REFERENCE_DATE,
    });

    assert.equal(report.exitCode, tc.expectedExit, `Expected exit=${tc.expectedExit} for ${tc.days}d @ ${tc.cutoff}`);
    assert.equal(certs[0]!.lifetimeDays, tc.days);
    assert.equal(certs[0]!.issuerVerified, true, 'Cryptographic signature verification against P-384 CA must succeed');

    if (tc.expectedRule) {
      assert.ok(
        report.findings.some((f) => f.ruleId === tc.expectedRule && f.isCliffViolation),
        `Expected cliff violation rule ${tc.expectedRule} for ${tc.days}d @ ${tc.cutoff}`,
      );
    }
  }
});

test('Chrome 164+ ECDSA P-256 CA distrust (OID 1.2.840.10045.3.1.7) vs safe ECDSA P-384 CA chain', () => {
  const badChain = buildSignedChainPem({
    caKeySpec: 'ec-p256',
    leafKeySpec: 'ec-p384',
    leafDays: 60,
    leafCn: 'blocked.example.com',
    caCn: 'Legacy P-256 Intermediate CA',
  });

  const badCerts = analyzePemCertificates(badChain.fullchainPem, {
    cutoffDate: '2027-03-15',
    referenceDate: REFERENCE_DATE,
    automation: 'cert-manager',
    acmeAri: true,
  });
  const badReport = buildAuditReport(badCerts, {
    cutoffDate: '2027-03-15',
    referenceDate: REFERENCE_DATE,
  });

  assert.equal(badReport.exitCode, 2);
  assert.equal(badCerts[1]!.isCa, true);
  assert.equal(badCerts[1]!.curveOid, CRYPTO_OIDS.EC_P256);
  assert.equal(badCerts[0]!.issuerIsP256Ca, true);
  assert.equal(badCerts[0]!.issuerVerified, true);
  assert.ok(badReport.findings.some((f) => f.ruleId === 'CC-CHROME164-P256-CA' && f.isCliffViolation));

  // Safe P-384 CA signing an ECDSA P-256 leaf must PASS Chrome 164+ CA P-256 policy
  const safeChain = buildSignedChainPem({
    caKeySpec: 'ec-p384',
    leafKeySpec: 'ec-p256',
    leafDays: 60,
    leafCn: 'ready.example.com',
    caCn: 'Safe P-384 Intermediate CA',
  });
  const safeCerts = analyzePemCertificates(safeChain.fullchainPem, {
    cutoffDate: '2027-03-15',
    referenceDate: REFERENCE_DATE,
    automation: 'cert-manager',
    acmeAri: true,
  });
  const safeReport = buildAuditReport(safeCerts, {
    cutoffDate: '2027-03-15',
    referenceDate: REFERENCE_DATE,
  });

  assert.equal(safeReport.exitCode, 0);
  assert.equal(safeReport.score, 100);
  assert.equal(safeCerts[1]!.curveOid, CRYPTO_OIDS.EC_P384);
  assert.equal(safeCerts[0]!.issuerIsP256Ca, false);
});

test('Detects legacy distrusted root CA, weak RSA-1024 key, SHA-1 signature, missing SAN, wildcard & manual renewal', () => {
  const weakKey = generateEphemeralKeyPair('rsa-1024');
  const weakPem = createEphemeralX509Pem({
    subjectCn: 'weak.legacy.example',
    issuerCn: 'Entrust Root Certification Authority - G2',
    issuerOrg: 'Entrust, Inc.',
    keyPair: weakKey,
    notBefore: new Date('2026-12-01T00:00:00.000Z'),
    notAfter: new Date('2027-01-30T00:00:00.000Z'),
    isCa: false,
    sans: [], // missing SAN!
    forceHash: 'sha1',
  });

  const certs = analyzePemCertificates(weakPem, {
    cutoffDate: '2027-03-15',
    referenceDate: REFERENCE_DATE,
    automation: 'manual',
  });
  const report = buildAuditReport(certs, { cutoffDate: '2027-03-15', referenceDate: REFERENCE_DATE });

  assert.equal(report.exitCode, 2);
  const rules = new Set(report.findings.map((f) => f.ruleId));
  assert.ok(rules.has('CC-CRYPTO-WEAK-KEY'));
  assert.ok(rules.has('CC-CRYPTO-WEAK-SIG'));
  assert.ok(rules.has('CC-CHROME-LEGACY-ROOT'));
  assert.ok(rules.has('CC-X509-MISSING-SAN'));
  assert.ok(rules.has('CC-OPS-MANUAL-RENEWAL'));

  // Wildcard DNS-01 check
  const wildChain = buildSignedChainPem({
    caKeySpec: 'ec-p384',
    leafKeySpec: 'ec-p384',
    leafDays: 60,
    leafCn: '*.edge.example.com',
    caCn: 'Safe P-384 Intermediate CA',
    sans: ['*.edge.example.com', 'edge.example.com'],
  });
  const wildCerts = analyzePemCertificates(wildChain.fullchainPem, {
    cutoffDate: '2027-03-15',
    referenceDate: REFERENCE_DATE,
    automation: 'cert-manager',
    acmeAri: true,
  });
  assert.ok(wildCerts[0]!.hasWildcard);
  assert.ok(wildCerts[0]!.findings.some((f) => f.ruleId === 'CC-X509-WILDCARD-DNS01'));
});

test('Parses Kubernetes cert-manager YAML and flags >100d duration', () => {
  const sampleYamlPath = path.resolve('samples/k8s-cert-manager-legacy.yaml');
  const report = scanPath(sampleYamlPath, {
    cutoffDate: '2027-03-15',
    referenceDate: REFERENCE_DATE,
  });

  assert.equal(report.exitCode, 2);
  assert.equal(report.certificates.length, 1);
  assert.equal(report.certificates[0]!.lifetimeDays, 200);
  assert.ok(report.findings.some((f) => f.ruleId === 'CC-SC081-100D' && f.isCliffViolation));

  const parsedInline = parseCertManagerYaml(
    `apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: good-cert\n  annotations:\n    certcliff.dev/acme-ari: "true"\nspec:\n  duration: 1440h\n  privateKey:\n    algorithm: ECDSA\n    size: 384\n  dnsNames:\n    - ok.example.com\n`,
  );
  assert.equal(parsedInline.length, 1);
  assert.equal(parsedInline[0]!.lifetimeDays, 60);
  assert.equal(parsedInline[0]!.acmeAri, true);
});

test('BigInt workload calculator, SARIF 2.1.0, Markdown summary, and Auto-Remediation outputs', () => {
  const legacyReport = scanPath(path.resolve('samples/legacy-fleet.json'), {
    cutoffDate: '2027-03-15',
    referenceDate: REFERENCE_DATE,
  });
  assert.equal(legacyReport.exitCode, 2);
  assert.ok(legacyReport.summary.p256CaViolations >= 2);
  assert.ok(legacyReport.summary.legacyRootViolations >= 1);

  const bigIntImpact = calculateWorkloadImpact(legacyReport.certificates, {
    outageCostPerHourUsd: 25_000,
    engineerHourlyRateUsd: 150,
    manualMinutesPerRenewal: 60,
    avgOutageHoursPerIncident: 4,
  });
  assert.equal(typeof bigIntImpact.estimatedOutageExposureCents2027, 'bigint');
  assert.ok(bigIntImpact.estimatedOutageExposureCents2027 > 0n);
  assert.ok(formatCentsToUsd(bigIntImpact.manualLaborCostCents2027).startsWith('$'));

  const sarif = toSarifReport(legacyReport) as {
    version: string;
    runs: Array<{ tool: { driver: { name: string; rules: unknown[] } }; results: unknown[] }>;
  };
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0]!.tool.driver.name, 'CertCliff 2027');
  assert.ok(sarif.runs[0]!.results.length >= 5);

  const md = toMarkdownSummary(legacyReport);
  assert.ok(md.includes('CertCliff 2027 — TLS Readiness Audit Summary'));
  assert.ok(md.includes('CLIFF VIOLATION'));
  assert.ok(md.includes('cert-manager.io/v1'));

  const rem = generateAutoRemediation(['api.example.com', '*.edge.example.com'], {
    keyAlgorithm: 'ecdsa-p384',
    durationDays: 60,
  });
  assert.ok(rem.certManagerYaml.includes('size: 384'));
  assert.ok(rem.certManagerYaml.includes('duration: 1440h'));
  assert.ok(rem.certManagerYaml.includes('dns01:'));
  assert.ok(rem.caddyfile.includes('key_type p384'));
  assert.ok(rem.nginxAcmeSnippet.includes('--keylength ec-384'));
});

test('Browser workbench docs/app.js parses real PEMs, scores all 3 presets, and escapes XSS in printable HTML', async () => {
  await import(pathToFileURL(path.resolve('docs/app.js')).href);
  const wb = (globalThis as unknown as {
    CertCliffWorkbench: {
      PRESETS: Record<string, { data: unknown }>;
      analyzeFleet: (raw: string, opts?: Record<string, unknown>) => {
        status: string;
        score: number;
        inputMode: string;
        summary: { p256CaViolations: number };
        findings: Array<{ ruleId: string }>;
      };
      buildPrintableHtmlReport: (res: unknown) => string;
    };
  }).CertCliffWorkbench;
  assert.ok(wb, 'CertCliffWorkbench global must initialize cleanly');

  const legacyRes = wb.analyzeFleet(JSON.stringify(wb.PRESETS.legacy398!.data), { cutoffDate: '2027-03-15' });
  assert.equal(legacyRes.status, 'CLIFF_VIOLATION');
  assert.ok(legacyRes.score <= 25);

  const mixedRes = wb.analyzeFleet(JSON.stringify(wb.PRESETS.mixed200!.data), { cutoffDate: '2027-03-15' });
  assert.equal(mixedRes.status, 'CLIFF_VIOLATION');
  assert.ok(mixedRes.summary.p256CaViolations >= 1);

  const readyRes = wb.analyzeFleet(JSON.stringify(wb.PRESETS.acmeReady60!.data), { cutoffDate: '2027-03-15' });
  assert.equal(readyRes.status, 'PASS');
  assert.equal(readyRes.score, 100);

  // Feed a real Node-generated P-256 CA + 120-day leaf PEM directly into browser ASN.1 DER parser
  const realPem = buildSignedChainPem({
    caKeySpec: 'ec-p256',
    leafKeySpec: 'ec-p384',
    leafDays: 120,
    leafCn: 'browser-pem.example.com',
    caCn: 'Browser P-256 CA',
  });
  const pemRes = wb.analyzeFleet(realPem.fullchainPem, { cutoffDate: '2027-03-15' });
  assert.equal(pemRes.inputMode, 'pem');
  assert.equal(pemRes.status, 'CLIFF_VIOLATION');
  assert.ok(pemRes.findings.some((f: { ruleId: string }) => f.ruleId === 'CC-CHROME164-P256-CA'));
  assert.ok(pemRes.findings.some((f: { ruleId: string }) => f.ruleId === 'CC-SC081-100D'));

  // XSS escaping verification on printable HTML export
  const xssPayload = JSON.stringify([
    {
      commonName: '<img src=x onerror="window.__xss=1"><script>window.__xss=2</script>',
      sans: ['<svg/onload=window.__xss=3>'],
      lifetimeDays: 200,
      issuer: '<b>Entrust</b>',
      automation: 'manual',
    },
  ]);
  const xssRes = wb.analyzeFleet(xssPayload, { cutoffDate: '2027-03-15' });
  const printableHtml: string = wb.buildPrintableHtmlReport(xssRes);
  assert.ok(!printableHtml.includes('<img src=x'));
  assert.ok(!printableHtml.includes('<script>window.__xss=2'));
  assert.ok(printableHtml.includes('&lt;img src=x onerror=&quot;window.__xss=1&quot;&gt;'));
  assert.ok(printableHtml.includes("script-src 'none'"));

  // Check inventory analyzer directly handles empty/clean list cleanly
  const singlePass = analyzeInventoryEntries(
    [{ commonName: 'ok.example.com', lifetimeDays: 60, keyAlgorithm: 'ECDSA P-384', automation: 'acme-ari', acmeAri: true }],
    { cutoffDate: '2027-03-15', referenceDate: REFERENCE_DATE },
  );
  assert.equal(singlePass[0]!.status, 'PASS');
});
