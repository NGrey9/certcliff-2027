import { X509Certificate } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const CERTCLIFF_VERSION = '1.0.1';
export const MS_PER_DAY = 86_400_000;

export const SC081V3_CUTOFFS = {
  CURRENT_200D: {
    id: 'SC081V3_200D',
    effectiveDate: '2026-03-15',
    maxDays: 200,
    recommendedRenewalDays: 120,
    label: 'CA/B Forum SC-081v3 Phase 1 (200-day max lifetime)',
  },
  CLIFF_2027_100D: {
    id: 'SC081V3_100D',
    effectiveDate: '2027-03-15',
    maxDays: 100,
    recommendedRenewalDays: 60,
    label: 'CA/B Forum SC-081v3 Phase 2 (100-day max lifetime — 15/03/2027)',
  },
  CLIFF_2029_47D: {
    id: 'SC081V3_47D',
    effectiveDate: '2029-03-15',
    maxDays: 47,
    recommendedRenewalDays: 30,
    label: 'CA/B Forum SC-081v3 Phase 3 (47-day max lifetime — 15/03/2029)',
  },
} as const;

export const CHROME_164_P256_CUTOFF = '2027-03-15';
export const DEFAULT_CUTOFF_DATE = '2027-03-15';

export const CRYPTO_OIDS = {
  EC_PUBLIC_KEY: '1.2.840.10045.2.1',
  EC_P256: '1.2.840.10045.3.1.7',
  EC_P384: '1.3.132.0.34',
  EC_P521: '1.3.132.0.35',
  EC_SECP256K1: '1.3.132.0.10',
  RSA_ENCRYPTION: '1.2.840.113549.1.1.1',
  ED25519: '1.3.101.112',
  ED448: '1.3.101.113',
  SIG_MD5_RSA: '1.2.840.113549.1.1.4',
  SIG_SHA1_RSA: '1.2.840.113549.1.1.5',
  SIG_SHA256_RSA: '1.2.840.113549.1.1.11',
  SIG_SHA384_RSA: '1.2.840.113549.1.1.12',
  SIG_SHA512_RSA: '1.2.840.113549.1.1.13',
  SIG_ECDSA_SHA1: '1.2.840.10045.4.1',
  SIG_ECDSA_SHA256: '1.2.840.10045.4.3.2',
  SIG_ECDSA_SHA384: '1.2.840.10045.4.3.3',
  SIG_ECDSA_SHA512: '1.2.840.10045.4.3.4',
} as const;

const OID_TO_NAME: Record<string, string> = {
  [CRYPTO_OIDS.EC_P256]: 'ECDSA P-256 (secp256r1)',
  [CRYPTO_OIDS.EC_P384]: 'ECDSA P-384 (secp384r1)',
  [CRYPTO_OIDS.EC_P521]: 'ECDSA P-521 (secp521r1)',
  [CRYPTO_OIDS.EC_SECP256K1]: 'ECDSA secp256k1',
  [CRYPTO_OIDS.RSA_ENCRYPTION]: 'RSA',
  [CRYPTO_OIDS.ED25519]: 'Ed25519',
  [CRYPTO_OIDS.ED448]: 'Ed448',
  [CRYPTO_OIDS.SIG_MD5_RSA]: 'md5WithRSAEncryption',
  [CRYPTO_OIDS.SIG_SHA1_RSA]: 'sha1WithRSAEncryption',
  [CRYPTO_OIDS.SIG_SHA256_RSA]: 'sha256WithRSAEncryption',
  [CRYPTO_OIDS.SIG_SHA384_RSA]: 'sha384WithRSAEncryption',
  [CRYPTO_OIDS.SIG_SHA512_RSA]: 'sha512WithRSAEncryption',
  [CRYPTO_OIDS.SIG_ECDSA_SHA1]: 'ecdsa-with-SHA1',
  [CRYPTO_OIDS.SIG_ECDSA_SHA256]: 'ecdsa-with-SHA256',
  [CRYPTO_OIDS.SIG_ECDSA_SHA384]: 'ecdsa-with-SHA384',
  [CRYPTO_OIDS.SIG_ECDSA_SHA512]: 'ecdsa-with-SHA512',
};

const LEGACY_DISTRUSTED_ROOT_PATTERNS: ReadonlyArray<{
  pattern: RegExp;
  label: string;
  reference: string;
}> = [
  {
    pattern: /\bentrust(?:\.net)?\b|\baffirmtrust\b/i,
    label: 'Entrust / AffirmTrust legacy root hierarchy',
    reference: 'Chrome Root Program Distrust (Chrome 131+ / legacy transition)',
  },
  {
    pattern: /\bcamerfirma\b|\bchambers of commerce root\b|\bglobal chambersign\b/i,
    label: 'Camerfirma legacy root hierarchy',
    reference: 'Chrome Root Program Distrust (Chrome 135+)',
  },
  {
    pattern: /\bchunghwa\b|\bepki root certification authority\b/i,
    label: 'Chunghwa Telecom legacy root hierarchy',
    reference: 'Chrome Root Program Distrust (Chrome 139+)',
  },
  {
    pattern: /\bnetlock\b.*\barany\b/i,
    label: 'NetLock Arany legacy root hierarchy',
    reference: 'Chrome Root Program Distrust (Chrome 139+)',
  },
  {
    pattern: /\bsymantec\b|\bverisign\b|\bwosign\b|\bstartcom\b|\bcnnic\b|\btrustcor\b/i,
    label: 'Distrusted legacy WebPKI root CA',
    reference: 'Chrome & Edge Root Program Distrust List',
  },
];

const AUTOMATED_MODES = new Set([
  'acme',
  'acme-ari',
  'cert-manager',
  'caddy',
  'certbot',
  'lego',
  'acme.sh',
  'aws-acm',
  'gcp-cas',
  'azure-keyvault-acme',
  'cloudflare',
  'cloudflare-universal',
  'automated',
]);

export type FindingSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type CertRole = 'leaf' | 'intermediate-ca' | 'root-ca';
export type RemediationTarget = 'cert-manager' | 'caddy' | 'nginx' | 'all';

export interface CertFinding {
  ruleId: string;
  severity: FindingSeverity;
  isCliffViolation: boolean;
  certId: string;
  subject: string;
  source: string;
  title: string;
  message: string;
  remediation: string;
  referenceUrl: string;
  metadata?: Record<string, string | number | boolean>;
}

export interface Sc081StageResult {
  compliant200d: boolean;
  compliant100d: boolean;
  compliant47d: boolean;
  activeThresholdDays: number;
  compliantActive: boolean;
}

export interface AnalyzedCertificate {
  id: string;
  source: string;
  sourceType: 'x509-pem' | 'json-inventory' | 'cert-manager-yaml';
  role: CertRole;
  isCa: boolean;
  subject: string;
  commonName: string;
  issuer: string;
  sans: string[];
  hasWildcard: boolean;
  validFrom: string;
  validTo: string;
  lifetimeMs: number;
  lifetimeDays: number;
  remainingDays: number;
  isExpired: boolean;
  keyAlgorithm: string;
  keyBits: number | null;
  curveOid: string | null;
  isP256Key: boolean;
  signatureAlgorithm: string;
  signatureOid: string | null;
  serialNumber: string;
  fingerprint256: string;
  chainPosition: number;
  chainDepth: number;
  issuerVerified: boolean | null;
  issuerKeyAlgorithm: string | null;
  issuerIsP256Ca: boolean;
  automation: string;
  isManualRenewal: boolean;
  acmeAriEnabled: boolean;
  sc081: Sc081StageResult;
  status: 'PASS' | 'WARN' | 'CLIFF_VIOLATION';
  findings: CertFinding[];
}

export interface ChainCaEntry {
  cn?: string;
  subject?: string;
  role?: 'intermediate-ca' | 'root-ca';
  keyAlgorithm?: string;
  curveOid?: string;
  keyBits?: number;
}

export interface InventoryCertInput {
  id?: string;
  name?: string;
  commonName?: string;
  domain?: string;
  subject?: string;
  sans?: string[];
  validFrom?: string;
  validTo?: string;
  lifetimeDays?: number;
  keyAlgorithm?: string;
  keyBits?: number;
  curveOid?: string;
  signatureAlgorithm?: string;
  issuer?: string;
  issuerKeyAlgorithm?: string;
  caKeyAlgorithm?: string;
  caCurveOid?: string;
  isCa?: boolean;
  role?: CertRole;
  chain?: ChainCaEntry[];
  automation?: string;
  acmeAri?: boolean;
  source?: string;
}

export interface WorkloadCalculatorOptions {
  outageCostPerHourUsd?: number;
  engineerHourlyRateUsd?: number;
  manualMinutesPerRenewal?: number;
  avgOutageHoursPerIncident?: number;
}

export interface WorkloadImpactBigInt {
  totalLeafCerts: number;
  manualLeafCerts: number;
  cliffBreachingCerts: number;
  p256CaViolations: number;
  renewalsPerYearBaseline: bigint;
  renewalsPerYear2027: bigint;
  renewalsPerYear2029: bigint;
  manualRenewalsPerYear2027: bigint;
  manualRenewalsPerYear2029: bigint;
  manualEngineeringMinutes2027: bigint;
  manualEngineeringMinutes2029: bigint;
  manualLaborCostCents2027: bigint;
  manualLaborCostCents2029: bigint;
  estimatedOutageExposureCents2027: bigint;
  estimatedAnnualSavingsWithAcmeCents: bigint;
}

export interface WorkloadImpactSerialized {
  totalLeafCerts: number;
  manualLeafCerts: number;
  cliffBreachingCerts: number;
  p256CaViolations: number;
  renewalsPerYearBaseline: string;
  renewalsPerYear2027: string;
  renewalsPerYear2029: string;
  manualRenewalsPerYear2027: string;
  manualRenewalsPerYear2029: string;
  manualEngineeringMinutes2027: string;
  manualEngineeringMinutes2029: string;
  manualLaborCostUsd2027: string;
  manualLaborCostUsd2029: string;
  estimatedOutageExposureUsd2027: string;
  estimatedAnnualSavingsWithAcmeUsd: string;
}

export interface RemediationPlan {
  targetDomains: string[];
  recommendedKeyAlgorithm: 'ECDSA P-384' | 'RSA-3072';
  recommendedDurationDays: number;
  recommendedRenewBeforeDays: number;
  certManagerYaml: string;
  caddyfile: string;
  nginxAcmeSnippet: string;
  migrationChecklist: string[];
}

export interface AuditReport {
  schemaVersion: '1.0.0';
  tool: 'certcliff-2027';
  toolVersion: string;
  generatedAt: string;
  cutoffDate: string;
  referenceDate: string;
  activeMaxDays: number;
  chrome164P256Enforced: boolean;
  status: 'PASS' | 'WARN' | 'CLIFF_VIOLATION';
  exitCode: 0 | 2;
  score: number;
  summary: {
    totalCertificates: number;
    leafCertificates: number;
    caCertificates: number;
    passCount: number;
    warnCount: number;
    cliffViolationCount: number;
    lifetimeViolations100d: number;
    lifetimeViolations47d: number;
    p256CaViolations: number;
    legacyRootViolations: number;
    manualRenewalCount: number;
    wildcardCount: number;
    totalFindings: number;
    criticalFindings: number;
    highFindings: number;
    mediumFindings: number;
  };
  workloadImpact: WorkloadImpactSerialized;
  certificates: AnalyzedCertificate[];
  findings: CertFinding[];
  remediationPlan: RemediationPlan;
}

export interface AnalyzeOptions {
  cutoffDate?: string;
  referenceDate?: string;
  sourceName?: string;
  automation?: string;
  acmeAri?: boolean;
  failOnWarning?: boolean;
  workload?: WorkloadCalculatorOptions;
}

export interface RemediationOptions {
  target?: RemediationTarget;
  keyAlgorithm?: 'ecdsa-p384' | 'rsa-3072';
  durationDays?: number;
  email?: string;
  namespace?: string;
  issuerName?: string;
  enableAri?: boolean;
}

export interface RuleDefinition {
  id: string;
  name: string;
  shortDescription: string;
  fullDescription: string;
  defaultLevel: 'error' | 'warning' | 'note';
  helpUri: string;
}

export const RULE_CATALOG: Record<string, RuleDefinition> = {
  'CC-SC081-200D': {
    id: 'CC-SC081-200D',
    name: 'Sc081v3Current200DayBreach',
    shortDescription: 'Certificate exceeds current 200-day CA/B Forum SC-081v3 maximum validity.',
    fullDescription:
      'Public TLS certificates exceeding 200 days violate CA/B Forum Ballot SC-081v3 Phase 1 (effective 15 March 2026) and will be rejected by browsers and modern CAs.',
    defaultLevel: 'error',
    helpUri: 'https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/',
  },
  'CC-SC081-100D': {
    id: 'CC-SC081-100D',
    name: 'Sc081v3Cliff100DayBreach',
    shortDescription: 'Certificate exceeds the 100-day CA/B Forum SC-081v3 validity cliff effective 15/03/2027.',
    fullDescription:
      'Effective 15 March 2027, CA/B Forum Ballot SC-081v3 reduces maximum TLS certificate lifetime and DCV reuse from 200 days to 100 days. Migrate to automated <=60-day ACME issuance.',
    defaultLevel: 'error',
    helpUri: 'https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/',
  },
  'CC-SC081-47D': {
    id: 'CC-SC081-47D',
    name: 'Sc081v3Future47DayReadiness',
    shortDescription: 'Certificate exceeds the 47-day CA/B Forum SC-081v3 validity ceiling effective 15/03/2029.',
    fullDescription:
      'Effective 15 March 2029, CA/B Forum Ballot SC-081v3 reduces maximum TLS lifetime to 47 days (with 10-day DCV reuse). Plan for automated 30-day ACME ARI renewal pipelines.',
    defaultLevel: 'warning',
    helpUri: 'https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/',
  },
  'CC-CHROME164-P256-CA': {
    id: 'CC-CHROME164-P256-CA',
    name: 'Chrome164EcdsaP256CaDistrust',
    shortDescription: 'CA or Intermediate certificate uses ECDSA P-256 (OID 1.2.840.10045.3.1.7), distrusted by Chrome 164+ / Edge on 15/03/2027.',
    fullDescription:
      'Beginning 00:00:00 UTC on 15 March 2027, Google Chrome (v164+) and Microsoft Edge distrust TLS certificate chains containing any CA or intermediate certificate backed by an ECDSA P-256 (secp256r1) key. Re-issue under an ECDSA P-384 or RSA-3072+ CA chain.',
    defaultLevel: 'error',
    helpUri: 'https://www.chromium.org/Home/chromium-security/root-ca-policy/',
  },
  'CC-CHROME-LEGACY-ROOT': {
    id: 'CC-CHROME-LEGACY-ROOT',
    name: 'ChromeLegacyRootCaDistrust',
    shortDescription: 'Certificate chains to a legacy or distrusted Root CA hierarchy under Chrome/Edge Root Program policy.',
    fullDescription:
      'Certificates issued under legacy distrusted root hierarchies (e.g., Entrust legacy, Camerfirma, Chunghwa legacy, NetLock Arany, Symantec/WoSign/StartCom) trigger hard browser security errors.',
    defaultLevel: 'error',
    helpUri: 'https://www.chromium.org/Home/chromium-security/root-ca-policy/',
  },
  'CC-CRYPTO-WEAK-KEY': {
    id: 'CC-CRYPTO-WEAK-KEY',
    name: 'WeakCryptographicKey',
    shortDescription: 'Certificate uses a weak or non-WebPKI public key algorithm/size (e.g., RSA < 2048 bits or secp256k1).',
    fullDescription:
      'TLS certificates must use at least RSA-2048 (RSA-3072 recommended) or WebPKI NIST curves (ECDSA P-384 recommended for CAs and modern leaves).',
    defaultLevel: 'error',
    helpUri: 'https://www.chromium.org/Home/chromium-security/root-ca-policy/',
  },
  'CC-CRYPTO-WEAK-SIG': {
    id: 'CC-CRYPTO-WEAK-SIG',
    name: 'WeakSignatureAlgorithm',
    shortDescription: 'Certificate is signed with deprecated SHA-1 or MD5 digest algorithm.',
    fullDescription:
      'SHA-1 and MD5 signatures are cryptographically broken and rejected by all modern TLS clients.',
    defaultLevel: 'error',
    helpUri: 'https://www.chromium.org/Home/chromium-security/root-ca-policy/',
  },
  'CC-X509-EXPIRED': {
    id: 'CC-X509-EXPIRED',
    name: 'CertificateExpired',
    shortDescription: 'Certificate has already expired relative to the evaluation reference date.',
    fullDescription:
      'Expired certificates cause immediate TLS handshake failures and service outages.',
    defaultLevel: 'error',
    helpUri: 'https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/',
  },
  'CC-X509-MISSING-SAN': {
    id: 'CC-X509-MISSING-SAN',
    name: 'MissingSubjectAltName',
    shortDescription: 'Leaf TLS certificate lacks a Subject Alternative Name (SAN) extension.',
    fullDescription:
      'Modern browsers (Chrome/Edge/Firefox) ignore Common Name (CN) fallback and require at least one DNS or IP Subject Alternative Name.',
    defaultLevel: 'error',
    helpUri: 'https://www.chromium.org/Home/chromium-security/root-ca-policy/',
  },
  'CC-X509-WILDCARD-DNS01': {
    id: 'CC-X509-WILDCARD-DNS01',
    name: 'WildcardCertificateDns01Requirement',
    shortDescription: 'Wildcard certificate detected — requires automated DNS-01 ACME challenges for 100-day / 47-day rotation.',
    fullDescription:
      'Wildcard SANs (*.domain) cannot use HTTP-01 validation and expand compromise blast radius. Ensure automated DNS-01 credentials or split into scoped per-service certificates.',
    defaultLevel: 'warning',
    helpUri: 'https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/',
  },
  'CC-OPS-MANUAL-RENEWAL': {
    id: 'CC-OPS-MANUAL-RENEWAL',
    name: 'ManualRenewalOutageRisk',
    shortDescription: 'Certificate relies on manual renewal without ACME/cert-manager automation.',
    fullDescription:
      'Under 100-day (3.65x/year) and 47-day (7.8x/year) lifecycles, manual ticket-based renewal sharply elevates outage probability and operational toil. Migrate to cert-manager, Caddy, or ACME ARI.',
    defaultLevel: 'warning',
    helpUri: 'https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/',
  },
  'CC-OPS-NO-ACME-ARI': {
    id: 'CC-OPS-NO-ACME-ARI',
    name: 'MissingAcmeAriSupport',
    shortDescription: 'Automated certificate lacks ACME Renewal Information (RFC 9773 ARI) support.',
    fullDescription:
      'ACME ARI enables CAs to signal early revocation or renewal windows dynamically before mass revocation or cliff transitions.',
    defaultLevel: 'note',
    helpUri: 'https://datatracker.ietf.org/doc/rfc9773/',
  },
  'CC-CA-RSA2048-ADVISORY': {
    id: 'CC-CA-RSA2048-ADVISORY',
    name: 'CaRsa2048UpgradeAdvisory',
    shortDescription: 'CA certificate uses RSA-2048; plan migration to ECDSA P-384 or RSA-3072+.',
    fullDescription:
      'While RSA-2048 remains temporarily accepted, modern root programs recommend ECDSA P-384 or RSA-3072+ for long-lived issuing hierarchies.',
    defaultLevel: 'note',
    helpUri: 'https://www.chromium.org/Home/chromium-security/root-ca-policy/',
  },
  'CC-CHAIN-UNBUNDLED-ECDSA256': {
    id: 'CC-CHAIN-UNBUNDLED-ECDSA256',
    name: 'UnbundledEcdsaSha256IssuerCheck',
    shortDescription: 'Leaf certificate is signed with ecdsa-with-SHA256 without a bundled CA chain — verify intermediate CA is not ECDSA P-256.',
    fullDescription:
      'A leaf signed with ecdsa-with-SHA256 often indicates an ECDSA P-256 issuing CA, which Chrome 164+/Edge distrust on 15/03/2027. Scan the fullchain PEM to verify intermediate CA key curve.',
    defaultLevel: 'warning',
    helpUri: 'https://www.chromium.org/Home/chromium-security/root-ca-policy/',
  },
};

// ============================================================================
// Pure ASN.1 DER TLV Parser (zero external dependencies)
// ============================================================================

interface DerNode {
  tag: number;
  start: number;
  headerLen: number;
  length: number;
  end: number;
  valueStart: number;
  constructed: boolean;
}

function readDerNode(buf: Uint8Array, offset: number): DerNode | null {
  if (offset >= buf.length) return null;
  const tag = buf[offset]!;
  const constructed = (tag & 0x20) !== 0;
  let pos = offset + 1;
  if (pos >= buf.length) return null;

  const firstLen = buf[pos++]!;
  let length = 0;
  if ((firstLen & 0x80) === 0) {
    length = firstLen;
  } else {
    const numBytes = firstLen & 0x7f;
    if (numBytes === 0 || numBytes > 4 || pos + numBytes > buf.length) return null;
    for (let i = 0; i < numBytes; i++) {
      length = (length << 8) | buf[pos++]!;
    }
  }
  const end = pos + length;
  if (end > buf.length) return null;
  return {
    tag,
    start: offset,
    headerLen: pos - offset,
    length,
    end,
    valueStart: pos,
    constructed,
  };
}

function readDerChildren(buf: Uint8Array, node: DerNode): DerNode[] {
  const children: DerNode[] = [];
  let cursor = node.valueStart;
  while (cursor < node.end) {
    const child = readDerNode(buf, cursor);
    if (!child || child.end > node.end) break;
    children.push(child);
    cursor = child.end;
  }
  return children;
}

export function decodeDerOid(buf: Uint8Array, start: number, end: number): string {
  if (start >= end) return '';
  const first = buf[start]!;
  const parts: number[] = [Math.floor(first / 40), first % 40];
  let value = 0;
  for (let i = start + 1; i < end; i++) {
    const b = buf[i]!;
    value = (value << 7) | (b & 0x7f);
    if ((b & 0x80) === 0) {
      parts.push(value);
      value = 0;
    }
  }
  return parts.join('.');
}

export interface DerInspectionResult {
  signatureOid: string | null;
  publicKeyOid: string | null;
  curveOid: string | null;
}

export function inspectCertificateDer(raw: Uint8Array): DerInspectionResult {
  const result: DerInspectionResult = {
    signatureOid: null,
    publicKeyOid: null,
    curveOid: null,
  };
  const root = readDerNode(raw, 0);
  if (!root || root.tag !== 0x30) return result;
  const topChildren = readDerChildren(raw, root);
  if (topChildren.length < 2) return result;

  const tbs = topChildren[0]!;
  const outerSigAlg = topChildren[1]!;

  if (outerSigAlg.tag === 0x30) {
    const sigChildren = readDerChildren(raw, outerSigAlg);
    const sigOidNode = sigChildren[0];
    if (sigOidNode && sigOidNode.tag === 0x06) {
      result.signatureOid = decodeDerOid(raw, sigOidNode.valueStart, sigOidNode.end);
    }
  }

  if (tbs.tag === 0x30) {
    const tbsChildren = readDerChildren(raw, tbs);
    // TBSCertificate layout: optional [0] version, serial, signature, issuer, validity, subject, subjectPublicKeyInfo
    let idx = 0;
    if (tbsChildren[0] && tbsChildren[0].tag === 0xa0) {
      idx = 1;
    }
    const spki = tbsChildren[idx + 5];
    if (spki && spki.tag === 0x30) {
      const spkiChildren = readDerChildren(raw, spki);
      const algSeq = spkiChildren[0];
      if (algSeq && algSeq.tag === 0x30) {
        const algChildren = readDerChildren(raw, algSeq);
        if (algChildren[0] && algChildren[0].tag === 0x06) {
          result.publicKeyOid = decodeDerOid(raw, algChildren[0].valueStart, algChildren[0].end);
        }
        if (algChildren[1] && algChildren[1].tag === 0x06) {
          result.curveOid = decodeDerOid(raw, algChildren[1].valueStart, algChildren[1].end);
        }
      }
    }
  }

  return result;
}

// ============================================================================
// Date, Cutoff & Policy Utilities
// ============================================================================

export function parseIsoDateStrict(dateStr: string, label: string): Date {
  const trimmed = dateStr.trim();
  if (!/^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)?$/.test(trimmed)) {
    throw new Error(`Invalid ${label} date "${dateStr}". Expected YYYY-MM-DD or ISO-8601 UTC timestamp.`);
  }
  const iso = trimmed.length === 10 ? `${trimmed}T00:00:00.000Z` : trimmed;
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    throw new Error(`Invalid ${label} date "${dateStr}".`);
  }
  // Verify calendar date did not roll over (e.g. 2027-02-31)
  if (trimmed.length === 10 && parsed.toISOString().slice(0, 10) !== trimmed) {
    throw new Error(`Calendar overflow in ${label} date "${dateStr}".`);
  }
  return parsed;
}

export function resolveActiveThresholdDays(cutoffDateStr: string): number {
  const cutoff = parseIsoDateStrict(cutoffDateStr, 'cutoff');
  const d2027 = parseIsoDateStrict(SC081V3_CUTOFFS.CLIFF_2027_100D.effectiveDate, '2027 cutoff');
  const d2029 = parseIsoDateStrict(SC081V3_CUTOFFS.CLIFF_2029_47D.effectiveDate, '2029 cutoff');

  if (cutoff.getTime() >= d2029.getTime()) return SC081V3_CUTOFFS.CLIFF_2029_47D.maxDays;
  if (cutoff.getTime() >= d2027.getTime()) return SC081V3_CUTOFFS.CLIFF_2027_100D.maxDays;
  return SC081V3_CUTOFFS.CURRENT_200D.maxDays;
}

export function isChrome164P256Enforced(cutoffDateStr: string): boolean {
  const cutoff = parseIsoDateStrict(cutoffDateStr, 'cutoff');
  const chromeCutoff = parseIsoDateStrict(CHROME_164_P256_CUTOFF, 'chrome cutoff');
  return cutoff.getTime() >= chromeCutoff.getTime();
}

export function extractCommonName(distinguishedName: string): string {
  const match = /(?:^|[\n,/])\s*CN\s*=\s*([^\n,/]+)/i.exec(distinguishedName);
  return match?.[1]?.trim() || distinguishedName.split('\n')[0]?.trim() || 'unknown';
}

export function parseSanString(sanRaw: string | undefined): string[] {
  if (!sanRaw || !sanRaw.trim()) return [];
  return sanRaw
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => part.replace(/^(?:DNS|IP Address|IP|URI|email):/i, '').trim())
    .filter(Boolean);
}

function isP256Descriptor(algo: string | null | undefined, curveOid: string | null | undefined): boolean {
  if (curveOid === CRYPTO_OIDS.EC_P256) return true;
  if (!algo) return false;
  return /\b(?:p-?256|secp256r1|prime256v1|1\.2\.840\.10045\.3\.1\.7)\b/i.test(algo);
}

function extractRsaBits(algo: string | null | undefined, explicitBits?: number | null): number | null {
  if (typeof explicitBits === 'number' && Number.isFinite(explicitBits) && explicitBits > 0) {
    return explicitBits;
  }
  if (!algo) return null;
  const m = /rsa[-_\s]*(\d{3,4})/i.exec(algo);
  return m?.[1] ? Number.parseInt(m[1], 10) : null;
}

function detectLegacyDistrustedRoot(issuerOrSubject: string): { label: string; reference: string } | null {
  for (const item of LEGACY_DISTRUSTED_ROOT_PATTERNS) {
    if (item.pattern.test(issuerOrSubject)) {
      return { label: item.label, reference: item.reference };
    }
  }
  return null;
}

function isWeakSignature(sigAlg: string | null | undefined, sigOid: string | null | undefined): boolean {
  if (
    sigOid === CRYPTO_OIDS.SIG_SHA1_RSA ||
    sigOid === CRYPTO_OIDS.SIG_MD5_RSA ||
    sigOid === CRYPTO_OIDS.SIG_ECDSA_SHA1
  ) {
    return true;
  }
  if (!sigAlg) return false;
  return /\b(?:sha-?1|md5)\b/i.test(sigAlg);
}

function normalizeAutomation(raw: string | undefined): { label: string; isManual: boolean } {
  const normalized = (raw ?? 'manual').trim().toLowerCase();
  if (!normalized || normalized === 'manual' || normalized === 'none' || normalized === 'ticket' || normalized === 'unknown') {
    return { label: normalized || 'manual', isManual: true };
  }
  if (AUTOMATED_MODES.has(normalized) || /acme|cert-?manager|caddy|certbot|lego|auto/i.test(normalized)) {
    return { label: normalized, isManual: false };
  }
  return { label: normalized, isManual: true };
}

function roundDays(ms: number): number {
  return Math.round((ms / MS_PER_DAY) * 100) / 100;
}

// ============================================================================
// Certificate Rule Evaluation
// ============================================================================

function evaluateCertificateFindings(
  cert: Omit<AnalyzedCertificate, 'status' | 'findings'>,
  cutoffDate: string,
  activeMaxDays: number,
  chromeP256Enforced: boolean,
): { status: 'PASS' | 'WARN' | 'CLIFF_VIOLATION'; findings: CertFinding[] } {
  const findings: CertFinding[] = [];

  const pushFinding = (f: Omit<CertFinding, 'certId' | 'subject' | 'source'>): void => {
    findings.push({
      ...f,
      certId: cert.id,
      subject: cert.commonName,
      source: cert.source,
    });
  };

  // 1. Expired check
  if (cert.isExpired) {
    pushFinding({
      ruleId: 'CC-X509-EXPIRED',
      severity: 'CRITICAL',
      isCliffViolation: true,
      title: 'Certificate has expired',
      message: `Certificate "${cert.commonName}" expired on ${cert.validTo} (${Math.abs(cert.remainingDays)} days ago).`,
      remediation: 'Re-issue immediately via automated ACME (<=60-day validity, ECDSA P-384 or RSA-3072).',
      referenceUrl: RULE_CATALOG['CC-X509-EXPIRED']!.helpUri,
      metadata: { validTo: cert.validTo, remainingDays: cert.remainingDays },
    });
  }

  // 2. Weak cryptographic signature (SHA-1 / MD5)
  if (isWeakSignature(cert.signatureAlgorithm, cert.signatureOid)) {
    pushFinding({
      ruleId: 'CC-CRYPTO-WEAK-SIG',
      severity: 'CRITICAL',
      isCliffViolation: true,
      title: 'Deprecated SHA-1/MD5 signature algorithm',
      message: `Certificate "${cert.commonName}" uses deprecated signature "${cert.signatureAlgorithm}" (OID ${cert.signatureOid ?? 'unknown'}).`,
      remediation: 'Re-issue with SHA-256 / SHA-384 signature (ECDSA P-384 + SHA-384 or RSA-3072 + SHA-256).',
      referenceUrl: RULE_CATALOG['CC-CRYPTO-WEAK-SIG']!.helpUri,
      metadata: { signatureAlgorithm: cert.signatureAlgorithm },
    });
  }

  // 3. Weak public key (RSA < 2048 or non-WebPKI curve secp256k1)
  if (
    (/rsa/i.test(cert.keyAlgorithm) && cert.keyBits !== null && cert.keyBits < 2048) ||
    cert.curveOid === CRYPTO_OIDS.EC_SECP256K1 ||
    /secp256k1/i.test(cert.keyAlgorithm)
  ) {
    pushFinding({
      ruleId: 'CC-CRYPTO-WEAK-KEY',
      severity: 'CRITICAL',
      isCliffViolation: true,
      title: 'Weak or non-WebPKI public key',
      message: `Certificate "${cert.commonName}" uses unsupported key "${cert.keyAlgorithm}"${cert.keyBits ? ` (${cert.keyBits}-bit)` : ''}.`,
      remediation: 'Rotate private key to ECDSA P-384 (secp384r1) or RSA-3072.',
      referenceUrl: RULE_CATALOG['CC-CRYPTO-WEAK-KEY']!.helpUri,
      metadata: { keyAlgorithm: cert.keyAlgorithm, keyBits: cert.keyBits ?? 0 },
    });
  }

  // 4. Chrome 164+ / Edge ECDSA P-256 CA/Intermediate Distrust (15/03/2027)
  if (cert.isCa && cert.isP256Key) {
    pushFinding({
      ruleId: 'CC-CHROME164-P256-CA',
      severity: 'CRITICAL',
      isCliffViolation: chromeP256Enforced,
      title: 'Chrome 164+ / Edge ECDSA P-256 CA Distrust Cliff (15/03/2027)',
      message: `CA certificate "${cert.commonName}" (${cert.role}) uses ECDSA P-256 (OID ${CRYPTO_OIDS.EC_P256}). Chrome 164+ and Edge distrust all P-256 CA/intermediate chains starting 2027-03-15 00:00:00 UTC.`,
      remediation: 'Switch issuing CA / ACME chain profile to an ECDSA P-384 (OID 1.3.132.0.34) or RSA-3072+ intermediate and root hierarchy before 2027-03-15.',
      referenceUrl: RULE_CATALOG['CC-CHROME164-P256-CA']!.helpUri,
      metadata: { curveOid: cert.curveOid ?? CRYPTO_OIDS.EC_P256, role: cert.role, cutoffDate },
    });
  } else if (!cert.isCa && cert.issuerIsP256Ca) {
    pushFinding({
      ruleId: 'CC-CHROME164-P256-CA',
      severity: 'CRITICAL',
      isCliffViolation: chromeP256Enforced,
      title: 'Leaf chains to Chrome 164+ Distrusted ECDSA P-256 CA (15/03/2027)',
      message: `Leaf certificate "${cert.commonName}" chains to an ECDSA P-256 CA/Intermediate (${cert.issuerKeyAlgorithm ?? 'ECDSA P-256'}, OID ${CRYPTO_OIDS.EC_P256}) issued by "${cert.issuer}". Chrome 164+ and Edge will hard-block this endpoint on 2027-03-15.`,
      remediation: 'Re-issue leaf certificate from a CA intermediate backed by ECDSA P-384 or RSA-3072+ and deploy the updated fullchain bundle.',
      referenceUrl: RULE_CATALOG['CC-CHROME164-P256-CA']!.helpUri,
      metadata: { issuer: cert.issuer, issuerKeyAlgorithm: cert.issuerKeyAlgorithm ?? 'ECDSA P-256', cutoffDate },
    });
  } else if (
    !cert.isCa &&
    cert.chainDepth <= 1 &&
    !cert.issuerKeyAlgorithm &&
    (cert.signatureOid === CRYPTO_OIDS.SIG_ECDSA_SHA256 || /ecdsa-with-sha256/i.test(cert.signatureAlgorithm))
  ) {
    pushFinding({
      ruleId: 'CC-CHAIN-UNBUNDLED-ECDSA256',
      severity: 'MEDIUM',
      isCliffViolation: false,
      title: 'Unbundled leaf signed with ecdsa-with-SHA256 — verify intermediate CA curve',
      message: `Leaf "${cert.commonName}" was scanned without its intermediate CA chain and uses ecdsa-with-SHA256. Confirm the issuing intermediate CA is not ECDSA P-256 before 2027-03-15.`,
      remediation: 'Supply the fullchain PEM bundle to CertCliff so intermediate/root CA key curves are cryptographically verified.',
      referenceUrl: RULE_CATALOG['CC-CHAIN-UNBUNDLED-ECDSA256']!.helpUri,
    });
  }

  // 5. Legacy Distrusted Root CA check
  const legacyMatch = detectLegacyDistrustedRoot(`${cert.issuer} ${cert.isCa ? cert.subject : ''}`);
  if (legacyMatch) {
    pushFinding({
      ruleId: 'CC-CHROME-LEGACY-ROOT',
      severity: 'CRITICAL',
      isCliffViolation: true,
      title: `Legacy distrusted Root CA detected (${legacyMatch.label})`,
      message: `Certificate "${cert.commonName}" references "${cert.issuer}" matching ${legacyMatch.label} (${legacyMatch.reference}).`,
      remediation: 'Migrate certificate issuance to a Chrome/Mozilla/Apple trusted modern CA supporting ACME ARI (e.g., Let\'s Encrypt P-384/RSA chain, Google Trust Services, ZeroSSL, DigiCert modern G2/G5).',
      referenceUrl: RULE_CATALOG['CC-CHROME-LEGACY-ROOT']!.helpUri,
      metadata: { issuer: cert.issuer, matchedHierarchy: legacyMatch.label },
    });
  }

  // 6. CA RSA-2048 upgrade advisory
  if (cert.isCa && /rsa/i.test(cert.keyAlgorithm) && cert.keyBits === 2048) {
    pushFinding({
      ruleId: 'CC-CA-RSA2048-ADVISORY',
      severity: 'INFO',
      isCliffViolation: false,
      title: 'CA uses RSA-2048 — consider ECDSA P-384 or RSA-3072+ migration',
      message: `CA "${cert.commonName}" uses RSA-2048. Consider transitioning to ECDSA P-384 or RSA-3072+ for post-2027 resilience.`,
      remediation: 'Prefer ECDSA P-384 or RSA-3072+ when selecting or rotating CA hierarchies.',
      referenceUrl: RULE_CATALOG['CC-CA-RSA2048-ADVISORY']!.helpUri,
    });
  }

  // 7. Leaf-only checks: SC-081v3 lifetime, SAN, Wildcard, Manual renewal, ACME ARI
  if (!cert.isCa) {
    const ms200 = SC081V3_CUTOFFS.CURRENT_200D.maxDays * MS_PER_DAY;
    const ms100 = SC081V3_CUTOFFS.CLIFF_2027_100D.maxDays * MS_PER_DAY;
    const ms47 = SC081V3_CUTOFFS.CLIFF_2029_47D.maxDays * MS_PER_DAY;

    if (cert.lifetimeMs > ms200) {
      pushFinding({
        ruleId: 'CC-SC081-200D',
        severity: 'CRITICAL',
        isCliffViolation: true,
        title: `Certificate lifetime (${cert.lifetimeDays}d) breaches current 200-day and 2027 100-day SC-081v3 caps`,
        message: `Leaf "${cert.commonName}" has a ${cert.lifetimeDays}-day validity window, violating both the active 200-day SC-081v3 Phase 1 limit and the 100-day 15/03/2027 cliff.`,
        remediation: 'Immediately shorten certificate duration to <=60 days (1440h) with automated ACME ARI renewal.',
        referenceUrl: RULE_CATALOG['CC-SC081-200D']!.helpUri,
        metadata: { lifetimeDays: cert.lifetimeDays, activeMaxDays },
      });
    } else if (cert.lifetimeMs > ms100) {
      const violatesActive = activeMaxDays <= SC081V3_CUTOFFS.CLIFF_2027_100D.maxDays;
      pushFinding({
        ruleId: 'CC-SC081-100D',
        severity: violatesActive ? 'HIGH' : 'MEDIUM',
        isCliffViolation: violatesActive,
        title: `Certificate lifetime (${cert.lifetimeDays}d) breaches the 100-day 15/03/2027 SC-081v3 cliff`,
        message: `Leaf "${cert.commonName}" has a ${cert.lifetimeDays}-day validity window (max allowed on ${cutoffDate}: ${activeMaxDays} days under CA/B Forum Ballot SC-081v3).`,
        remediation: 'Reconfigure cert-manager / ACME client duration to 60 days (1440h) and renewBefore to 20 days (480h) before 15/03/2027.',
        referenceUrl: RULE_CATALOG['CC-SC081-100D']!.helpUri,
        metadata: { lifetimeDays: cert.lifetimeDays, activeMaxDays, cutoffDate },
      });
    } else if (cert.lifetimeMs > ms47) {
      const violatesActive = activeMaxDays <= SC081V3_CUTOFFS.CLIFF_2029_47D.maxDays;
      pushFinding({
        ruleId: 'CC-SC081-47D',
        severity: violatesActive ? 'HIGH' : 'INFO',
        isCliffViolation: violatesActive,
        title: violatesActive
          ? `Certificate lifetime (${cert.lifetimeDays}d) breaches the 47-day 15/03/2029 SC-081v3 cliff`
          : `2027 Ready (${cert.lifetimeDays}d <= 100d); future 15/03/2029 47-day advisory`,
        message: `Leaf "${cert.commonName}" has a ${cert.lifetimeDays}-day lifetime. ${violatesActive ? 'This exceeds the 47-day cutoff.' : 'Fully compliant for 15/03/2027 (<=100d); plan 30-day ACME renewal before 15/03/2029.'}`,
        remediation: 'Adopt 30-day to 45-day ACME ARI renewal windows before 15/03/2029.',
        referenceUrl: RULE_CATALOG['CC-SC081-47D']!.helpUri,
        metadata: { lifetimeDays: cert.lifetimeDays, activeMaxDays, cutoffDate },
      });
    }

    if (cert.sans.length === 0) {
      pushFinding({
        ruleId: 'CC-X509-MISSING-SAN',
        severity: 'CRITICAL',
        isCliffViolation: true,
        title: 'Leaf certificate missing Subject Alternative Name (SAN)',
        message: `Leaf "${cert.commonName}" contains no SAN DNS/IP entries. Chrome and Edge reject CN-only certificates.`,
        remediation: 'Add explicit DNS/IP Subject Alternative Names (dnsNames in cert-manager or SAN list in CSR).',
        referenceUrl: RULE_CATALOG['CC-X509-MISSING-SAN']!.helpUri,
      });
    }

    if (cert.hasWildcard) {
      pushFinding({
        ruleId: 'CC-X509-WILDCARD-DNS01',
        severity: 'MEDIUM',
        isCliffViolation: false,
        title: 'Wildcard SAN requires automated DNS-01 ACME rotation',
        message: `Leaf "${cert.commonName}" includes wildcard SAN (${cert.sans.filter((s) => s.startsWith('*.')).join(', ')}). Short 100d/47d lifecycles require automated DNS-01 solver credentials.`,
        remediation: 'Configure least-privilege DNS-01 API token (Cloudflare/Route53/CloudDNS) in cert-manager or replace with per-service HTTP-01 certificates.',
        referenceUrl: RULE_CATALOG['CC-X509-WILDCARD-DNS01']!.helpUri,
      });
    }

    if (cert.isManualRenewal) {
      pushFinding({
        ruleId: 'CC-OPS-MANUAL-RENEWAL',
        severity: 'HIGH',
        isCliffViolation: false,
        title: 'Manual renewal workflow detected (high outage risk under 100-day / 47-day cliff)',
        message: `Leaf "${cert.commonName}" uses "${cert.automation}" renewal with no ACME/cert-manager automation. At 100-day lifecycles (3.65x/yr) and 47-day lifecycles (7.8x/yr), manual renewal creates acute outage exposure.`,
        remediation: 'Automate issuance using cert-manager (Kubernetes), Caddy, or acme.sh/Certbot with ACME ARI (RFC 9773).',
        referenceUrl: RULE_CATALOG['CC-OPS-MANUAL-RENEWAL']!.helpUri,
        metadata: { automation: cert.automation },
      });
    } else if (!cert.acmeAriEnabled) {
      pushFinding({
        ruleId: 'CC-OPS-NO-ACME-ARI',
        severity: 'INFO',
        isCliffViolation: false,
        title: 'ACME ARI (RFC 9773) renewal signaling not enabled',
        message: `Automated leaf "${cert.commonName}" (${cert.automation}) does not advertise ACME ARI support.`,
        remediation: 'Upgrade ACME client (cert-manager >=1.16, Caddy >=2.8, acme.sh/lego latest) to honor CA-driven ARI renewal windows.',
        referenceUrl: RULE_CATALOG['CC-OPS-NO-ACME-ARI']!.helpUri,
      });
    }
  }

  const hasCliffViolation = findings.some((f) => f.isCliffViolation);
  const hasWarn = findings.some((f) => f.severity === 'HIGH' || f.severity === 'MEDIUM');
  const status: 'PASS' | 'WARN' | 'CLIFF_VIOLATION' = hasCliffViolation
    ? 'CLIFF_VIOLATION'
    : hasWarn
      ? 'WARN'
      : 'PASS';

  return { status, findings };
}

// ============================================================================
// PEM X.509 Bundle Parser & Cryptographic Chain Analyzer
// ============================================================================

const PEM_CERT_REGEX = /-----BEGIN CERTIFICATE-----[\r\n]+([\s\S]*?)-----END CERTIFICATE-----/g;

export function extractPemBlocks(pemContent: string): string[] {
  const blocks: string[] = [];
  PEM_CERT_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null = PEM_CERT_REGEX.exec(pemContent);
  while (match !== null) {
    blocks.push(match[0].trim());
    match = PEM_CERT_REGEX.exec(pemContent);
  }
  return blocks;
}

interface ParsedPemUnit {
  index: number;
  x509: X509Certificate;
  der: DerInspectionResult;
  keyAlgorithm: string;
  keyBits: number | null;
  curveOid: string | null;
  isP256Key: boolean;
  isSelfSigned: boolean;
  role: CertRole;
}

function describePublicKey(
  x509: X509Certificate,
  der: DerInspectionResult,
): { keyAlgorithm: string; keyBits: number | null; curveOid: string | null; isP256Key: boolean } {
  const keyType = x509.publicKey.asymmetricKeyType ?? 'unknown';
  const details = x509.publicKey.asymmetricKeyDetails ?? {};

  if (keyType === 'ec') {
    const namedCurve = details.namedCurve ?? '';
    let curveOid = der.curveOid;
    if (!curveOid) {
      if (namedCurve === 'prime256v1' || namedCurve === 'secp256r1') curveOid = CRYPTO_OIDS.EC_P256;
      else if (namedCurve === 'secp384r1') curveOid = CRYPTO_OIDS.EC_P384;
      else if (namedCurve === 'secp521r1') curveOid = CRYPTO_OIDS.EC_P521;
      else if (namedCurve === 'secp256k1') curveOid = CRYPTO_OIDS.EC_SECP256K1;
    }
    const isP256 = curveOid === CRYPTO_OIDS.EC_P256 || namedCurve === 'prime256v1' || namedCurve === 'secp256r1';
    const label = curveOid && OID_TO_NAME[curveOid] ? OID_TO_NAME[curveOid]! : `ECDSA (${namedCurve || 'unknown'})`;
    const bits = curveOid === CRYPTO_OIDS.EC_P256 ? 256 : curveOid === CRYPTO_OIDS.EC_P384 ? 384 : curveOid === CRYPTO_OIDS.EC_P521 ? 521 : null;
    return { keyAlgorithm: label, keyBits: bits, curveOid, isP256Key: isP256 };
  }

  if (keyType === 'rsa' || keyType === 'rsa-pss') {
    const bits = details.modulusLength ?? null;
    return {
      keyAlgorithm: bits ? `RSA-${bits}` : 'RSA',
      keyBits: bits,
      curveOid: null,
      isP256Key: false,
    };
  }

  if (keyType === 'ed25519') {
    return { keyAlgorithm: 'Ed25519', keyBits: 256, curveOid: CRYPTO_OIDS.ED25519, isP256Key: false };
  }

  if (keyType === 'ed448') {
    return { keyAlgorithm: 'Ed448', keyBits: 448, curveOid: CRYPTO_OIDS.ED448, isP256Key: false };
  }

  return { keyAlgorithm: keyType.toUpperCase(), keyBits: null, curveOid: der.curveOid, isP256Key: false };
}

export function analyzePemCertificates(pemContent: string, options: AnalyzeOptions = {}): AnalyzedCertificate[] {
  const blocks = extractPemBlocks(pemContent);
  if (blocks.length === 0) {
    throw new Error(`No valid PEM "BEGIN CERTIFICATE" blocks found in ${options.sourceName ?? 'input'}.`);
  }

  const cutoffDate = options.cutoffDate ?? DEFAULT_CUTOFF_DATE;
  const referenceDate = options.referenceDate
    ? parseIsoDateStrict(options.referenceDate, 'reference')
    : new Date();
  const activeMaxDays = resolveActiveThresholdDays(cutoffDate);
  const chromeP256Enforced = isChrome164P256Enforced(cutoffDate);
  const source = options.sourceName ?? 'inline.pem';
  const automation = normalizeAutomation(options.automation);
  const acmeAriEnabled = Boolean(options.acmeAri ?? false);

  const units: ParsedPemUnit[] = blocks.map((block, index) => {
    let x509: X509Certificate;
    try {
      x509 = new X509Certificate(block);
    } catch (err) {
      throw new Error(
        `Failed to parse X.509 PEM certificate #${index + 1} in ${source}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    const der = inspectCertificateDer(x509.raw);
    const keyInfo = describePublicKey(x509, der);
    const isSelfSigned = x509.subject === x509.issuer && x509.checkIssued(x509);
    const role: CertRole = x509.ca ? (isSelfSigned ? 'root-ca' : 'intermediate-ca') : 'leaf';
    return {
      index,
      x509,
      der,
      ...keyInfo,
      isSelfSigned,
      role,
    };
  });

  // Determine cryptographic issuer linkage within the bundle
  const findIssuerUnit = (child: ParsedPemUnit): ParsedPemUnit | null => {
    for (const candidate of units) {
      if (candidate === child) continue;
      if (child.x509.checkIssued(candidate.x509)) {
        return candidate;
      }
    }
    return null;
  };

  // Detect whether any ancestor CA in a leaf's chain uses ECDSA P-256
  const hasP256Ancestor = (unit: ParsedPemUnit): { found: boolean; issuerKeyAlgorithm: string | null } => {
    const visited = new Set<ParsedPemUnit>([unit]);
    let current = findIssuerUnit(unit);
    let immediateAlgo: string | null = current ? current.keyAlgorithm : null;
    while (current && !visited.has(current)) {
      visited.add(current);
      if (current.isP256Key) {
        return { found: true, issuerKeyAlgorithm: current.keyAlgorithm };
      }
      current = findIssuerUnit(current);
    }
    // Fallback: if bundle has multiple certs and any CA in the bundle is P-256 while DN matches or bundle is a single chain
    if (!immediateAlgo && !unit.x509.ca) {
      const caUnit = units.find((u) => u.x509.ca);
      if (caUnit) {
        immediateAlgo = caUnit.keyAlgorithm;
        if (caUnit.isP256Key) return { found: true, issuerKeyAlgorithm: caUnit.keyAlgorithm };
      }
    }
    return { found: false, issuerKeyAlgorithm: immediateAlgo };
  };

  return units.map((unit) => {
    const x509 = unit.x509;
    const validFromDate = x509.validFromDate;
    const validToDate = x509.validToDate;
    const lifetimeMs = Math.max(0, validToDate.getTime() - validFromDate.getTime());
    const lifetimeDays = roundDays(lifetimeMs);
    const remainingDays = roundDays(validToDate.getTime() - referenceDate.getTime());
    const isExpired = validToDate.getTime() < referenceDate.getTime();
    const commonName = extractCommonName(x509.subject);
    const sans = parseSanString(x509.subjectAltName);
    const hasWildcard = sans.some((s) => s.startsWith('*.'));

    const issuerUnit = findIssuerUnit(unit);
    let issuerVerified: boolean | null = null;
    if (issuerUnit) {
      try {
        issuerVerified = x509.verify(issuerUnit.x509.publicKey);
      } catch {
        issuerVerified = false;
      }
    } else if (unit.isSelfSigned) {
      try {
        issuerVerified = x509.verify(x509.publicKey);
      } catch {
        issuerVerified = false;
      }
    }

    const ancestorP256 = hasP256Ancestor(unit);
    const sigOid = unit.der.signatureOid ?? (x509 as unknown as { signatureAlgorithmOid?: string }).signatureAlgorithmOid ?? null;
    const sigAlg =
      (sigOid && OID_TO_NAME[sigOid]) ||
      (x509 as unknown as { signatureAlgorithm?: string }).signatureAlgorithm ||
      'unknown';

    const sc081: Sc081StageResult = {
      compliant200d: x509.ca ? true : lifetimeMs <= SC081V3_CUTOFFS.CURRENT_200D.maxDays * MS_PER_DAY,
      compliant100d: x509.ca ? true : lifetimeMs <= SC081V3_CUTOFFS.CLIFF_2027_100D.maxDays * MS_PER_DAY,
      compliant47d: x509.ca ? true : lifetimeMs <= SC081V3_CUTOFFS.CLIFF_2029_47D.maxDays * MS_PER_DAY,
      activeThresholdDays: activeMaxDays,
      compliantActive: x509.ca ? true : lifetimeMs <= activeMaxDays * MS_PER_DAY,
    };

    const baseCert: Omit<AnalyzedCertificate, 'status' | 'findings'> = {
      id: `${path.basename(source)}#${unit.index + 1}`,
      source,
      sourceType: 'x509-pem',
      role: unit.role,
      isCa: x509.ca,
      subject: x509.subject.replace(/\n/g, ', '),
      commonName,
      issuer: x509.issuer.replace(/\n/g, ', '),
      sans,
      hasWildcard,
      validFrom: validFromDate.toISOString(),
      validTo: validToDate.toISOString(),
      lifetimeMs,
      lifetimeDays,
      remainingDays,
      isExpired,
      keyAlgorithm: unit.keyAlgorithm,
      keyBits: unit.keyBits,
      curveOid: unit.curveOid,
      isP256Key: unit.isP256Key,
      signatureAlgorithm: sigAlg,
      signatureOid: sigOid,
      serialNumber: x509.serialNumber,
      fingerprint256: x509.fingerprint256,
      chainPosition: unit.index,
      chainDepth: units.length,
      issuerVerified,
      issuerKeyAlgorithm: ancestorP256.issuerKeyAlgorithm,
      issuerIsP256Ca: ancestorP256.found,
      automation: x509.ca ? 'ca-managed' : automation.label,
      isManualRenewal: x509.ca ? false : automation.isManual,
      acmeAriEnabled: x509.ca ? true : acmeAriEnabled,
      sc081,
    };

    const evaluated = evaluateCertificateFindings(baseCert, cutoffDate, activeMaxDays, chromeP256Enforced);
    return {
      ...baseCert,
      ...evaluated,
    };
  });
}

// ============================================================================
// JSON Inventory Analyzer
// ============================================================================

export function analyzeInventoryEntries(
  entries: InventoryCertInput[],
  options: AnalyzeOptions = {},
): AnalyzedCertificate[] {
  const cutoffDate = options.cutoffDate ?? DEFAULT_CUTOFF_DATE;
  const referenceDate = options.referenceDate
    ? parseIsoDateStrict(options.referenceDate, 'reference')
    : new Date();
  const activeMaxDays = resolveActiveThresholdDays(cutoffDate);
  const chromeP256Enforced = isChrome164P256Enforced(cutoffDate);
  const defaultSource = options.sourceName ?? 'inventory.json';

  return entries.map((entry, idx) => {
    const commonName =
      entry.commonName?.trim() ||
      entry.domain?.trim() ||
      entry.name?.trim() ||
      (entry.subject ? extractCommonName(entry.subject) : '') ||
      `cert-${idx + 1}`;
    const source = entry.source?.trim() || defaultSource;
    const isCa = Boolean(entry.isCa || entry.role === 'intermediate-ca' || entry.role === 'root-ca');
    const role: CertRole = entry.role ?? (isCa ? 'intermediate-ca' : 'leaf');

    let validFromDate: Date;
    let validToDate: Date;
    let lifetimeMs: number;

    if (entry.validFrom && entry.validTo) {
      validFromDate = parseIsoDateStrict(entry.validFrom, 'validFrom');
      validToDate = parseIsoDateStrict(entry.validTo, 'validTo');
      lifetimeMs = Math.max(0, validToDate.getTime() - validFromDate.getTime());
    } else if (typeof entry.lifetimeDays === 'number' && Number.isFinite(entry.lifetimeDays) && entry.lifetimeDays >= 0) {
      lifetimeMs = Math.round(entry.lifetimeDays * MS_PER_DAY);
      validFromDate = entry.validFrom ? parseIsoDateStrict(entry.validFrom, 'validFrom') : new Date(referenceDate.getTime() - 10 * MS_PER_DAY);
      validToDate = new Date(validFromDate.getTime() + lifetimeMs);
    } else {
      throw new Error(`Inventory item "${commonName}" must specify either validFrom/validTo or lifetimeDays.`);
    }

    const lifetimeDays = roundDays(lifetimeMs);
    const remainingDays = roundDays(validToDate.getTime() - referenceDate.getTime());
    const isExpired = validToDate.getTime() < referenceDate.getTime();
    const sans = Array.isArray(entry.sans)
      ? entry.sans.map((s) => String(s).trim()).filter(Boolean)
      : isCa
        ? []
        : [commonName];
    const hasWildcard = sans.some((s) => s.startsWith('*.'));

    const keyAlgorithm = entry.keyAlgorithm?.trim() || 'ECDSA P-384';
    const curveOid =
      entry.curveOid?.trim() ||
      (isP256Descriptor(keyAlgorithm, null)
        ? CRYPTO_OIDS.EC_P256
        : /p-?384|secp384r1/i.test(keyAlgorithm)
          ? CRYPTO_OIDS.EC_P384
          : /p-?521|secp521r1/i.test(keyAlgorithm)
            ? CRYPTO_OIDS.EC_P521
            : null);
    const isP256Key = isP256Descriptor(keyAlgorithm, curveOid);
    const keyBits = extractRsaBits(keyAlgorithm, entry.keyBits) ?? (isP256Key ? 256 : curveOid === CRYPTO_OIDS.EC_P384 ? 384 : null);

    const chainEntries = Array.isArray(entry.chain) ? entry.chain : [];
    const chainP256Entry = chainEntries.find((c) => isP256Descriptor(c.keyAlgorithm, c.curveOid));
    const issuerKeyAlgorithm =
      entry.issuerKeyAlgorithm?.trim() ||
      entry.caKeyAlgorithm?.trim() ||
      chainP256Entry?.keyAlgorithm ||
      chainEntries[0]?.keyAlgorithm ||
      null;
    const issuerIsP256Ca =
      Boolean(chainP256Entry) || isP256Descriptor(issuerKeyAlgorithm, entry.caCurveOid);

    const issuer =
      entry.issuer?.trim() ||
      chainEntries.map((c) => c.cn || c.subject).filter(Boolean).join(' -> ') ||
      'Unknown CA';
    const automation = normalizeAutomation(entry.automation ?? options.automation);
    const acmeAriEnabled = Boolean(entry.acmeAri ?? (automation.label === 'acme-ari' || automation.label === 'caddy'));
    const sigAlg = entry.signatureAlgorithm?.trim() || (keyAlgorithm.includes('RSA') ? 'sha256WithRSAEncryption' : 'ecdsa-with-SHA384');

    const sc081: Sc081StageResult = {
      compliant200d: isCa ? true : lifetimeMs <= SC081V3_CUTOFFS.CURRENT_200D.maxDays * MS_PER_DAY,
      compliant100d: isCa ? true : lifetimeMs <= SC081V3_CUTOFFS.CLIFF_2027_100D.maxDays * MS_PER_DAY,
      compliant47d: isCa ? true : lifetimeMs <= SC081V3_CUTOFFS.CLIFF_2029_47D.maxDays * MS_PER_DAY,
      activeThresholdDays: activeMaxDays,
      compliantActive: isCa ? true : lifetimeMs <= activeMaxDays * MS_PER_DAY,
    };

    const baseCert: Omit<AnalyzedCertificate, 'status' | 'findings'> = {
      id: entry.id?.trim() || `inv-${idx + 1}`,
      source,
      sourceType: 'json-inventory',
      role,
      isCa,
      subject: entry.subject?.trim() || `CN=${commonName}`,
      commonName,
      issuer,
      sans,
      hasWildcard,
      validFrom: validFromDate.toISOString(),
      validTo: validToDate.toISOString(),
      lifetimeMs,
      lifetimeDays,
      remainingDays,
      isExpired,
      keyAlgorithm,
      keyBits,
      curveOid,
      isP256Key,
      signatureAlgorithm: sigAlg,
      signatureOid: null,
      serialNumber: 'INVENTORY',
      fingerprint256: 'INVENTORY',
      chainPosition: 0,
      chainDepth: 1 + chainEntries.length,
      issuerVerified: null,
      issuerKeyAlgorithm,
      issuerIsP256Ca,
      automation: isCa ? 'ca-managed' : automation.label,
      isManualRenewal: isCa ? false : automation.isManual,
      acmeAriEnabled: isCa ? true : acmeAriEnabled,
      sc081,
    };

    const evaluated = evaluateCertificateFindings(baseCert, cutoffDate, activeMaxDays, chromeP256Enforced);
    return {
      ...baseCert,
      ...evaluated,
    };
  });
}

export function parseInventoryJson(rawJson: string, sourceName = 'inventory.json'): InventoryCertInput[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    throw new Error(`Invalid JSON inventory in ${sourceName}: ${err instanceof Error ? err.message : String(err)}`);
  }

  if (Array.isArray(parsed)) {
    return parsed as InventoryCertInput[];
  }
  if (parsed && typeof parsed === 'object') {
    const obj = parsed as Record<string, unknown>;
    if (Array.isArray(obj.certificates)) return obj.certificates as InventoryCertInput[];
    if (Array.isArray(obj.fleet)) return obj.fleet as InventoryCertInput[];
    if (Array.isArray(obj.items)) return obj.items as InventoryCertInput[];
    if ('commonName' in obj || 'domain' in obj || 'validFrom' in obj || 'lifetimeDays' in obj) {
      return [obj as InventoryCertInput];
    }
  }
  throw new Error(`Unrecognized certificate inventory JSON structure in ${sourceName}. Expected an array or { "certificates": [...] }.`);
}

// ============================================================================
// Kubernetes cert-manager YAML Scanner (zero-dependency)
// ============================================================================

function parseGoDurationToDays(durationRaw: string): number | null {
  const cleaned = durationRaw.trim().replace(/^["']|["']$/g, '');
  const match = /^(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$/i.exec(cleaned);
  if (!match || !cleaned) return null;
  const days = Number.parseInt(match[1] ?? '0', 10);
  const hours = Number.parseInt(match[2] ?? '0', 10);
  const mins = Number.parseInt(match[3] ?? '0', 10);
  const secs = Number.parseInt(match[4] ?? '0', 10);
  const totalHours = days * 24 + hours + mins / 60 + secs / 3600;
  return totalHours > 0 ? Math.round((totalHours / 24) * 100) / 100 : null;
}

export function parseCertManagerYaml(yamlContent: string, sourceName = 'certificate.yaml'): InventoryCertInput[] {
  const docs = yamlContent.split(/^---\s*$/m).map((d) => d.trim()).filter(Boolean);
  const results: InventoryCertInput[] = [];

  for (let i = 0; i < docs.length; i++) {
    const doc = docs[i]!;
    if (!/apiVersion:\s*["']?cert-manager\.io\//i.test(doc)) continue;
    if (!/kind:\s*["']?Certificate\b/i.test(doc)) continue;

    const nameMatch = /^\s*name:\s*["']?([^\s"']+)["']?/m.exec(doc);
    const commonNameMatch = /^\s*commonName:\s*["']?([^\s"']+)["']?/m.exec(doc);
    const durationMatch = /^\s*duration:\s*["']?([^\s"'#]+)["']?/m.exec(doc);
    const isCaMatch = /^\s*isCA:\s*(true|false)/mi.exec(doc);
    const issuerNameMatch = /issuerRef:[\s\S]*?^\s+name:\s*["']?([^\s"'#]+)["']?/m.exec(doc);
    const privAlgoMatch = /privateKey:[\s\S]*?^\s+algorithm:\s*["']?([^\s"'#]+)["']?/m.exec(doc);
    const privSizeMatch = /privateKey:[\s\S]*?^\s+size:\s*(\d+)/m.exec(doc);
    const ariAnnotation = /acme\.cert-manager\.io\/ari|certcliff\.dev\/acme-ari:\s*["']?true["']?/i.test(doc);

    const dnsNames: string[] = [];
    const dnsSection = /dnsNames:\s*\n((?:\s+-\s+[^\n]+\n?)+)/m.exec(doc);
    if (dnsSection?.[1]) {
      for (const line of dnsSection[1].split('\n')) {
        const item = /^\s+-\s+["']?([^\s"'#]+)["']?/.exec(line);
        if (item?.[1]) dnsNames.push(item[1]);
      }
    }

    const lifetimeDays = durationMatch?.[1] ? (parseGoDurationToDays(durationMatch[1]) ?? 90) : 90;
    const isCa = isCaMatch?.[1]?.toLowerCase() === 'true';
    const rawAlgo = (privAlgoMatch?.[1] ?? 'RSA').toUpperCase();
    const rawSize = privSizeMatch?.[1] ? Number.parseInt(privSizeMatch[1], 10) : rawAlgo === 'ECDSA' ? 256 : 2048;
    const keyAlgorithm = rawAlgo === 'ECDSA' ? `ECDSA P-${rawSize}` : `${rawAlgo}-${rawSize}`;
    const commonName = commonNameMatch?.[1] || dnsNames[0] || nameMatch?.[1] || `k8s-cert-${i + 1}`;

    results.push({
      id: `${path.basename(sourceName)}:${nameMatch?.[1] ?? i + 1}`,
      commonName,
      sans: dnsNames.length > 0 ? dnsNames : [commonName],
      lifetimeDays,
      keyAlgorithm,
      keyBits: rawSize,
      isCa,
      role: isCa ? 'intermediate-ca' : 'leaf',
      issuer: issuerNameMatch?.[1] ? `cert-manager Issuer: ${issuerNameMatch[1]}` : 'cert-manager Issuer',
      automation: 'cert-manager',
      acmeAri: ariAnnotation,
      source: sourceName,
    });
  }

  return results;
}

// ============================================================================
// BigInt Annual Outage Risk & Renewal Workload Calculator
// ============================================================================

export function formatCentsToUsd(cents: bigint): string {
  const negative = cents < 0n;
  const abs = negative ? -cents : cents;
  const dollars = abs / 100n;
  const rem = abs % 100n;
  const dollarsFormatted = dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return `${negative ? '-' : ''}$${dollarsFormatted}.${rem.toString().padStart(2, '0')}`;
}

function ceilDivBigInt(numerator: bigint, denominator: bigint): bigint {
  if (denominator <= 0n) return 0n;
  if (numerator <= 0n) return 0n;
  return (numerator + denominator - 1n) / denominator;
}

export function calculateWorkloadImpact(
  certs: AnalyzedCertificate[],
  options: WorkloadCalculatorOptions = {},
): WorkloadImpactBigInt {
  const outageCostPerHourCents = BigInt(Math.max(0, Math.round((options.outageCostPerHourUsd ?? 15_000) * 100)));
  const engineerRatePerHourCents = BigInt(Math.max(0, Math.round((options.engineerHourlyRateUsd ?? 120) * 100)));
  const manualMinutes = BigInt(Math.max(1, Math.round(options.manualMinutesPerRenewal ?? 45)));
  const avgOutageHours = BigInt(Math.max(1, Math.round(options.avgOutageHoursPerIncident ?? 3)));

  const leafCerts = certs.filter((c) => !c.isCa);
  const manualLeaves = leafCerts.filter((c) => c.isManualRenewal);
  const cliffBreachingCerts = certs.filter((c) => c.status === 'CLIFF_VIOLATION');
  const p256CaViolations = certs.filter((c) =>
    c.findings.some((f) => f.ruleId === 'CC-CHROME164-P256-CA'),
  ).length;

  // Compute exact integer annual renewals using BigInt (365-day year)
  let renewalsBaseline = 0n;
  for (const cert of leafCerts) {
    const safeDays = BigInt(Math.max(1, Math.round(cert.lifetimeDays)));
    renewalsBaseline += ceilDivBigInt(365n, safeDays);
  }

  const leafCount = BigInt(leafCerts.length);
  const manualCount = BigInt(manualLeaves.length);

  // Under 100-day cliff, practical renewal window is ~60 days (ceil(365/60) = 7 cycles/yr or at max 90d = 5 cycles/yr -> use 60d operational target = 6 cycles/yr, or 4 minimum at 90d; exact: ceil(365/67) = 6 for 100d cap with 33% renewBefore)
  const cyclesPerCert2027 = ceilDivBigInt(365n, 67n); // 6 renewals/yr (100-day cert renewed at 67%)
  const cyclesPerCert2029 = ceilDivBigInt(365n, 31n); // 12 renewals/yr (47-day cert renewed at 67%)

  const renewalsPerYear2027 = leafCount * cyclesPerCert2027;
  const renewalsPerYear2029 = leafCount * cyclesPerCert2029;
  const manualRenewalsPerYear2027 = manualCount * cyclesPerCert2027;
  const manualRenewalsPerYear2029 = manualCount * cyclesPerCert2029;

  const manualEngineeringMinutes2027 = manualRenewalsPerYear2027 * manualMinutes;
  const manualEngineeringMinutes2029 = manualRenewalsPerYear2029 * manualMinutes;

  const manualLaborCostCents2027 = (manualEngineeringMinutes2027 * engineerRatePerHourCents) / 60n;
  const manualLaborCostCents2029 = (manualEngineeringMinutes2029 * engineerRatePerHourCents) / 60n;

  // Risk exposure model (exact BigInt integer basis points):
  // - Each Chrome 164+ P-256 CA violation or expired/legacy root cert carries 100% cliff incident probability on 2027-03-15 (10000 bps)
  // - Each SC-081v3 >100d lifetime violation without automation carries 35% incident probability (3500 bps); automated >100d carries 15% (1500 bps)
  // - Each manual renewal operation carries 4% human-error outage probability per renewal cycle (400 bps)
  const incidentCostCents = outageCostPerHourCents * avgOutageHours;
  let totalRiskBps = 0n;

  for (const cert of certs) {
    const hasHardChromeBlock = cert.findings.some(
      (f) =>
        f.ruleId === 'CC-CHROME164-P256-CA' ||
        f.ruleId === 'CC-CHROME-LEGACY-ROOT' ||
        f.ruleId === 'CC-X509-EXPIRED',
    );
    const hasLifetimeCliff = cert.findings.some(
      (f) => f.ruleId === 'CC-SC081-100D' || f.ruleId === 'CC-SC081-200D',
    );

    if (hasHardChromeBlock) {
      totalRiskBps += 10_000n;
    } else if (hasLifetimeCliff) {
      totalRiskBps += cert.isManualRenewal ? 3_500n : 1_500n;
    }
  }
  totalRiskBps += manualRenewalsPerYear2027 * 400n;

  const estimatedOutageExposureCents2027 = (totalRiskBps * incidentCostCents) / 10_000n;
  // Moving to ACME ARI + P-384 eliminates ~92% of manual labor & cliff outage exposure
  const estimatedAnnualSavingsWithAcmeCents =
    ((manualLaborCostCents2027 + estimatedOutageExposureCents2027) * 92n) / 100n;

  return {
    totalLeafCerts: leafCerts.length,
    manualLeafCerts: manualLeaves.length,
    cliffBreachingCerts: cliffBreachingCerts.length,
    p256CaViolations,
    renewalsPerYearBaseline: renewalsBaseline,
    renewalsPerYear2027,
    renewalsPerYear2029,
    manualRenewalsPerYear2027,
    manualRenewalsPerYear2029,
    manualEngineeringMinutes2027,
    manualEngineeringMinutes2029,
    manualLaborCostCents2027,
    manualLaborCostCents2029,
    estimatedOutageExposureCents2027,
    estimatedAnnualSavingsWithAcmeCents,
  };
}

export function serializeWorkloadImpact(impact: WorkloadImpactBigInt): WorkloadImpactSerialized {
  return {
    totalLeafCerts: impact.totalLeafCerts,
    manualLeafCerts: impact.manualLeafCerts,
    cliffBreachingCerts: impact.cliffBreachingCerts,
    p256CaViolations: impact.p256CaViolations,
    renewalsPerYearBaseline: impact.renewalsPerYearBaseline.toString(),
    renewalsPerYear2027: impact.renewalsPerYear2027.toString(),
    renewalsPerYear2029: impact.renewalsPerYear2029.toString(),
    manualRenewalsPerYear2027: impact.manualRenewalsPerYear2027.toString(),
    manualRenewalsPerYear2029: impact.manualRenewalsPerYear2029.toString(),
    manualEngineeringMinutes2027: impact.manualEngineeringMinutes2027.toString(),
    manualEngineeringMinutes2029: impact.manualEngineeringMinutes2029.toString(),
    manualLaborCostUsd2027: formatCentsToUsd(impact.manualLaborCostCents2027),
    manualLaborCostUsd2029: formatCentsToUsd(impact.manualLaborCostCents2029),
    estimatedOutageExposureUsd2027: formatCentsToUsd(impact.estimatedOutageExposureCents2027),
    estimatedAnnualSavingsWithAcmeUsd: formatCentsToUsd(impact.estimatedAnnualSavingsWithAcmeCents),
  };
}

// ============================================================================
// Auto-Remediation Generator (cert-manager YAML, Caddyfile, Nginx + acme.sh)
// ============================================================================

function sanitizeHostnameForConfig(raw: string): string {
  const cleaned = raw.trim().replace(/[^a-zA-Z0-9.*-]/g, '');
  return cleaned || 'app.example.com';
}

export function generateAutoRemediation(
  domainsInput: string[],
  options: RemediationOptions = {},
): RemediationPlan {
  const uniqueDomains = Array.from(
    new Set(
      domainsInput
        .map(sanitizeHostnameForConfig)
        .filter((d) => d.includes('.') && !d.startsWith('cert-')),
    ),
  );
  const targetDomains = uniqueDomains.length > 0 ? uniqueDomains.slice(0, 12) : ['api.example.com', 'app.example.com'];
  const keyAlgo = options.keyAlgorithm === 'rsa-3072' ? 'RSA-3072' : 'ECDSA P-384';
  const durationDays = Math.min(90, Math.max(14, Math.round(options.durationDays ?? 60)));
  const renewBeforeDays = Math.max(7, Math.floor(durationDays / 3));
  const durationHours = durationDays * 24;
  const renewBeforeHours = renewBeforeDays * 24;
  const email = (options.email ?? 'sre-tls@example.com').replace(/[^a-zA-Z0-9@._+-]/g, '');
  const namespace = (options.namespace ?? 'production').replace(/[^a-zA-Z0-9-]/g, '') || 'production';
  const issuerName = (options.issuerName ?? 'acme-sc081v3-p384').replace(/[^a-zA-Z0-9-]/g, '') || 'acme-sc081v3-p384';
  const enableAri = options.enableAri !== false;
  const hasWildcard = targetDomains.some((d) => d.startsWith('*.'));

  const dnsYamlLines = targetDomains.map((d) => `    - "${d}"`).join('\n');
  const privKeyYaml =
    keyAlgo === 'RSA-3072'
      ? `    algorithm: RSA\n    size: 3072\n    rotationPolicy: Always`
      : `    algorithm: ECDSA\n    size: 384\n    rotationPolicy: Always`;

  const certManagerYaml = [
    `# CertCliff 2027 Auto-Remediation — CA/B Forum SC-081v3 (${durationDays}d) + Chrome 164+ P-384 Safe`,
    `apiVersion: cert-manager.io/v1`,
    `kind: ClusterIssuer`,
    `metadata:`,
    `  name: ${issuerName}`,
    `  annotations:`,
    `    certcliff.dev/sc081v3-ready: "2027-03-15"`,
    ...(enableAri ? [`    certcliff.dev/acme-ari: "true"`] : []),
    `spec:`,
    `  acme:`,
    `    server: https://acme-v02.api.letsencrypt.org/directory`,
    `    email: ${email}`,
    `    privateKeySecretRef:`,
    `      name: ${issuerName}-account-key`,
    `    solvers:`,
    hasWildcard
      ? [
          `      - dns01:`,
          `          cloudflare:`,
          `            apiTokenSecretRef:`,
          `              name: cloudflare-dns01-token`,
          `              key: api-token`,
        ].join('\n')
      : [
          `      - http01:`,
          `          ingress:`,
          `            ingressClassName: nginx`,
        ].join('\n'),
    `---`,
    `apiVersion: cert-manager.io/v1`,
    `kind: Certificate`,
    `metadata:`,
    `  name: fleet-tls-sc081v3`,
    `  namespace: ${namespace}`,
    `  annotations:`,
    `    certcliff.dev/sc081v3-stage: "${durationDays <= 47 ? '2029-47d' : '2027-100d'}"`,
    ...(enableAri ? [`    certcliff.dev/acme-ari: "true"`] : []),
    `spec:`,
    `  secretName: fleet-tls-sc081v3-secret`,
    `  duration: ${durationHours}h # ${durationDays} days (compliant with 15/03/2027 100-day cliff)`,
    `  renewBefore: ${renewBeforeHours}h # auto-renew ${renewBeforeDays} days before expiry`,
    `  issuerRef:`,
    `    name: ${issuerName}`,
    `    kind: ClusterIssuer`,
    `  privateKey:`,
    privKeyYaml,
    `  dnsNames:`,
    dnsYamlLines,
  ].join('\n');

  const caddyKeyType = keyAlgo === 'RSA-3072' ? 'rsa3072' : 'p384';
  const caddyBlocks = targetDomains
    .map(
      (d) =>
        `${d} {\n  tls {\n    key_type ${caddyKeyType}\n    protocols tls1.2 tls1.3\n  }\n  reverse_proxy 127.0.0.1:8080\n}`,
    )
    .join('\n\n');

  const caddyfile = [
    `# CertCliff 2027 Caddyfile — Automatic ACME ARI (RFC 9773) + ${keyAlgo}`,
    `{`,
    `  email ${email}`,
    `  key_type ${caddyKeyType}`,
    `  # Caddy v2.8+ automatically enables ACME Renewal Information (ARI)`,
    `}`,
    ``,
    caddyBlocks,
  ].join('\n');

  const primaryDomain = targetDomains[0]!;
  const acmeKeyLen = keyAlgo === 'RSA-3072' ? '3072' : 'ec-384';
  const acmeDomainsFlags = targetDomains.map((d) => `-d "${d}"`).join(' \\\n  ');
  const nginxAcmeSnippet = [
    `# CertCliff 2027 Nginx + acme.sh Auto-Renewal (${durationDays}-day cadence, ${keyAlgo})`,
    `# Step 1: Issue with ECDSA P-384 / RSA-3072 and automated reload`,
    `acme.sh --issue \\`,
    `  ${acmeDomainsFlags} \\`,
    `  --keylength ${acmeKeyLen} \\`,
    `  --days ${durationDays} \\`,
    `  ${hasWildcard ? '--dns dns_cf' : '--nginx'} \\`,
    `  --server letsencrypt`,
    ``,
    `acme.sh --install-cert -d "${primaryDomain}" ${keyAlgo === 'ECDSA P-384' ? '--ecc ' : ''}\\`,
    `  --fullchain-file /etc/nginx/ssl/${primaryDomain}.fullchain.pem \\`,
    `  --key-file /etc/nginx/ssl/${primaryDomain}.key.pem \\`,
    `  --reloadcmd "nginx -t && systemctl reload nginx"`,
    ``,
    `# Step 2: Nginx TLS 1.3 Server Block`,
    `server {`,
    `  listen 443 ssl http2;`,
    `  server_name ${targetDomains.join(' ')};`,
    `  ssl_certificate     /etc/nginx/ssl/${primaryDomain}.fullchain.pem;`,
    `  ssl_certificate_key /etc/nginx/ssl/${primaryDomain}.key.pem;`,
    `  ssl_protocols       TLSv1.2 TLSv1.3;`,
    `  ssl_ecdh_curve      X25519:secp384r1;`,
    `  ssl_prefer_server_ciphers off;`,
    `  add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;`,
    `}`,
  ].join('\n');

  const migrationChecklist = [
    `Verify all public TLS leaf certificates are issued with <= ${durationDays}d validity (strictly <= 100 days before 2027-03-15, <= 47 days before 2029-03-15).`,
    `Audit every fullchain bundle to confirm zero intermediate or root CAs use ECDSA P-256 (OID 1.2.840.10045.3.1.7) — re-issue under ECDSA P-384 or RSA-3072+ chains.`,
    `Replace any legacy distrusted Root CA (Entrust legacy, Camerfirma, Chunghwa legacy, Symantec/WoSign) with a modern Chrome Root Program compliant ACME CA.`,
    `Eliminate ticket-based manual renewals by deploying cert-manager, Caddy, or acme.sh with ACME ARI (RFC 9773) enabled.`,
    `Enforce CertCliff GitHub Action (uses: NGrey9/certcliff-2027@v1) in CI to block PRs introducing >100-day durations or ECDSA P-256 CA chains.`,
  ];

  return {
    targetDomains,
    recommendedKeyAlgorithm: keyAlgo,
    recommendedDurationDays: durationDays,
    recommendedRenewBeforeDays: renewBeforeDays,
    certManagerYaml,
    caddyfile,
    nginxAcmeSnippet,
    migrationChecklist,
  };
}

// ============================================================================
// Report Aggregation, Scoring, SARIF 2.1.0 & Markdown Summary
// ============================================================================

function computeReadinessScore(certs: AnalyzedCertificate[], findings: CertFinding[]): number {
  if (certs.length === 0) return 100;
  let penalty = 0;
  for (const f of findings) {
    if (f.severity === 'CRITICAL') penalty += 30;
    else if (f.severity === 'HIGH') penalty += 15;
    else if (f.severity === 'MEDIUM') penalty += 8;
    else if (f.severity === 'LOW') penalty += 2;
  }
  // Normalize gently for large fleets while ensuring a single critical breach still caps score <= 70
  const maxCriticalPresent = findings.some((f) => f.severity === 'CRITICAL');
  const maxCliffPresent = findings.some((f) => f.isCliffViolation);
  const scaledPenalty = certs.length > 4 ? Math.round((penalty * 4) / certs.length) : penalty;
  let score = Math.max(0, 100 - scaledPenalty);
  if (maxCriticalPresent) score = Math.min(score, 65);
  else if (maxCliffPresent) score = Math.min(score, 78);
  return score;
}

export function buildAuditReport(
  certs: AnalyzedCertificate[],
  options: AnalyzeOptions = {},
): AuditReport {
  const cutoffDate = options.cutoffDate ?? DEFAULT_CUTOFF_DATE;
  const referenceDate = options.referenceDate
    ? parseIsoDateStrict(options.referenceDate, 'reference').toISOString()
    : new Date().toISOString();
  const activeMaxDays = resolveActiveThresholdDays(cutoffDate);
  const chromeP256Enforced = isChrome164P256Enforced(cutoffDate);

  const allFindings = certs.flatMap((c) => c.findings);
  const leafCerts = certs.filter((c) => !c.isCa);
  const caCerts = certs.filter((c) => c.isCa);

  const passCount = certs.filter((c) => c.status === 'PASS').length;
  const warnCount = certs.filter((c) => c.status === 'WARN').length;
  const cliffViolationCount = certs.filter((c) => c.status === 'CLIFF_VIOLATION').length;
  const lifetimeViolations100d = leafCerts.filter((c) => !c.sc081.compliant100d).length;
  const lifetimeViolations47d = leafCerts.filter((c) => !c.sc081.compliant47d).length;
  const p256CaViolations = certs.filter((c) =>
    c.findings.some((f) => f.ruleId === 'CC-CHROME164-P256-CA'),
  ).length;
  const legacyRootViolations = certs.filter((c) =>
    c.findings.some((f) => f.ruleId === 'CC-CHROME-LEGACY-ROOT'),
  ).length;
  const manualRenewalCount = leafCerts.filter((c) => c.isManualRenewal).length;
  const wildcardCount = leafCerts.filter((c) => c.hasWildcard).length;

  const hasCliffViolation =
    cliffViolationCount > 0 ||
    (Boolean(options.failOnWarning) && warnCount > 0);
  const status: 'PASS' | 'WARN' | 'CLIFF_VIOLATION' =
    cliffViolationCount > 0 ? 'CLIFF_VIOLATION' : warnCount > 0 ? 'WARN' : 'PASS';
  const exitCode: 0 | 2 = hasCliffViolation ? 2 : 0;
  const score = computeReadinessScore(certs, allFindings);

  const workloadBigInt = calculateWorkloadImpact(certs, options.workload);
  const workloadImpact = serializeWorkloadImpact(workloadBigInt);

  const remediationDomains = leafCerts.flatMap((c) => (c.sans.length > 0 ? c.sans : [c.commonName]));
  const remediationPlan = generateAutoRemediation(remediationDomains, {
    durationDays: activeMaxDays <= 47 ? 30 : 60,
    keyAlgorithm: 'ecdsa-p384',
    enableAri: true,
  });

  return {
    schemaVersion: '1.0.0',
    tool: 'certcliff-2027',
    toolVersion: CERTCLIFF_VERSION,
    generatedAt: referenceDate,
    cutoffDate,
    referenceDate,
    activeMaxDays,
    chrome164P256Enforced: chromeP256Enforced,
    status,
    exitCode,
    score,
    summary: {
      totalCertificates: certs.length,
      leafCertificates: leafCerts.length,
      caCertificates: caCerts.length,
      passCount,
      warnCount,
      cliffViolationCount,
      lifetimeViolations100d,
      lifetimeViolations47d,
      p256CaViolations,
      legacyRootViolations,
      manualRenewalCount,
      wildcardCount,
      totalFindings: allFindings.length,
      criticalFindings: allFindings.filter((f) => f.severity === 'CRITICAL').length,
      highFindings: allFindings.filter((f) => f.severity === 'HIGH').length,
      mediumFindings: allFindings.filter((f) => f.severity === 'MEDIUM').length,
    },
    workloadImpact,
    certificates: certs,
    findings: allFindings,
    remediationPlan,
  };
}

// ============================================================================
// Directory / File Scanner
// ============================================================================

const IGNORED_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', '.next', 'coverage']);
const MAX_FILE_BYTES = 2 * 1024 * 1024;

function collectScannableFiles(targetPath: string): string[] {
  const resolved = path.resolve(targetPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Target path does not exist: ${targetPath}`);
  }
  const stat = fs.lstatSync(resolved);
  if (stat.isFile()) {
    return [resolved];
  }
  if (!stat.isDirectory()) {
    throw new Error(`Unsupported file system entry: ${targetPath}`);
  }

  const files: string[] = [];
  const walk = (dir: string): void => {
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!IGNORED_DIRS.has(entry.name)) {
          walk(fullPath);
        }
        continue;
      }
      if (!entry.isFile()) continue;
      const ext = path.extname(entry.name).toLowerCase();
      if (['.pem', '.crt', '.cer', '.json', '.yaml', '.yml'].includes(ext)) {
        files.push(fullPath);
      }
    }
  };

  walk(resolved);
  return files;
}

export function scanPath(targetPath: string, options: AnalyzeOptions = {}): AuditReport {
  const files = collectScannableFiles(targetPath);
  const allCerts: AnalyzedCertificate[] = [];
  const singleFileMode = fs.statSync(path.resolve(targetPath)).isFile();

  for (const filePath of files) {
    const stat = fs.statSync(filePath);
    if (stat.size > MAX_FILE_BYTES) {
      if (singleFileMode) {
        throw new Error(`File exceeds maximum supported size (${MAX_FILE_BYTES} bytes): ${filePath}`);
      }
      continue;
    }

    const content = fs.readFileSync(filePath, 'utf8');
    const ext = path.extname(filePath).toLowerCase();
    const displaySource = singleFileMode ? path.basename(filePath) : path.relative(path.resolve(targetPath), filePath).replace(/\\/g, '/');

    if (ext === '.pem' || ext === '.crt' || ext === '.cer') {
      const certs = analyzePemCertificates(content, { ...options, sourceName: displaySource });
      allCerts.push(...certs);
    } else if (ext === '.json') {
      if (!singleFileMode && !/"(?:certificates|fleet|validFrom|lifetimeDays|commonName)"/.test(content)) {
        continue;
      }
      const items = parseInventoryJson(content, displaySource);
      const certs = analyzeInventoryEntries(items, { ...options, sourceName: displaySource });
      allCerts.push(...certs);
    } else if (ext === '.yaml' || ext === '.yml') {
      const items = parseCertManagerYaml(content, displaySource);
      if (items.length > 0) {
        const certs = analyzeInventoryEntries(items, { ...options, sourceName: displaySource });
        allCerts.push(...certs);
      } else if (singleFileMode) {
        throw new Error(`No cert-manager.io/v1 Certificate resources found in ${displaySource}.`);
      }
    }
  }

  if (allCerts.length === 0) {
    throw new Error(`No X.509 PEM certificates, JSON inventories, or cert-manager YAML manifests found at: ${targetPath}`);
  }

  return buildAuditReport(allCerts, options);
}

// ============================================================================
// SARIF 2.1.0 & GitHub Actions Summary Markdown Exporters
// ============================================================================

function severityToSarifLevel(severity: FindingSeverity): 'error' | 'warning' | 'note' {
  if (severity === 'CRITICAL' || severity === 'HIGH') return 'error';
  if (severity === 'MEDIUM') return 'warning';
  return 'note';
}

export function toSarifReport(report: AuditReport): Record<string, unknown> {
  const usedRuleIds = Array.from(new Set(report.findings.map((f) => f.ruleId)));
  const rules = (usedRuleIds.length > 0 ? usedRuleIds : Object.keys(RULE_CATALOG)).map((id) => {
    const def = RULE_CATALOG[id] ?? {
      id,
      name: id,
      shortDescription: id,
      fullDescription: id,
      defaultLevel: 'warning' as const,
      helpUri: 'https://github.com/NGrey9/certcliff-2027',
    };
    return {
      id: def.id,
      name: def.name,
      shortDescription: { text: def.shortDescription },
      fullDescription: { text: def.fullDescription },
      defaultConfiguration: { level: def.defaultLevel },
      helpUri: def.helpUri,
    };
  });

  const results = report.findings.map((f) => ({
    ruleId: f.ruleId,
    level: severityToSarifLevel(f.severity),
    message: {
      text: `${f.message} Remediation: ${f.remediation}`,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: f.source.replace(/\\/g, '/'),
          },
          region: {
            startLine: 1,
          },
        },
      },
    ],
    properties: {
      severity: f.severity,
      isCliffViolation: f.isCliffViolation,
      certId: f.certId,
      subject: f.subject,
      ...(f.metadata ?? {}),
    },
  }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'CertCliff 2027',
            version: report.toolVersion,
            informationUri: 'https://ngrey9.github.io/certcliff-2027/',
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            properties: {
              cutoffDate: report.cutoffDate,
              activeMaxDays: report.activeMaxDays,
              score: report.score,
              status: report.status,
            },
          },
        ],
        results,
      },
    ],
  };
}

function escapeMarkdownCell(text: string): string {
  return text.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

export function toMarkdownSummary(report: AuditReport): string {
  const badge =
    report.status === 'PASS'
      ? 'PASS (SC-081v3 & Chrome 164+ Ready)'
      : report.status === 'WARN'
        ? 'WARN (Operational Hardening Recommended)'
        : 'CLIFF VIOLATION (Action Required Before 15/03/2027)';

  const lines: string[] = [
    `# CertCliff 2027 — TLS Readiness Audit Summary`,
    ``,
    `- **Verdict:** **${badge}** (Exit Code \`${report.exitCode}\`)`,
    `- **Readiness Score:** **${report.score} / 100**`,
    `- **Active Policy Cutoff:** \`${report.cutoffDate}\` (Max Leaf Validity: **${report.activeMaxDays} days** · Chrome 164+ P-256 CA Distrust: **${report.chrome164P256Enforced ? 'ENFORCED' : 'ADVISORY'}**)`,
    `- **Fleet Totals:** \`${report.summary.totalCertificates}\` certs (\`${report.summary.leafCertificates}\` leaf, \`${report.summary.caCertificates}\` CA) · \`${report.summary.cliffViolationCount}\` cliff violations · \`${report.summary.p256CaViolations}\` P-256 CA hits · \`${report.summary.manualRenewalCount}\` manual renewals`,
    `- **2027 Workload & Exposure (BigInt):** \`${report.workloadImpact.renewalsPerYear2027}\` renewals/yr (\`${report.workloadImpact.manualLaborCostUsd2027}\` manual labor · \`${report.workloadImpact.estimatedOutageExposureUsd2027}\` estimated outage risk)`,
    ``,
    `## Certificate Evaluation Matrix`,
    ``,
    `| Certificate | Role | Lifetime | Key | Issuer / CA Risk | Automation | Status |`,
    `| :--- | :--- | :---: | :--- | :--- | :--- | :---: |`,
  ];

  for (const cert of report.certificates) {
    const caRisk = cert.isP256Key && cert.isCa
      ? 'P-256 CA (DISTRUSTED 15/03/2027)'
      : cert.issuerIsP256Ca
        ? 'Chains to P-256 CA (DISTRUSTED)'
        : cert.issuer;
    lines.push(
      `| \`${escapeMarkdownCell(cert.commonName)}\` | ${cert.role} | ${cert.lifetimeDays}d | ${escapeMarkdownCell(cert.keyAlgorithm)} | ${escapeMarkdownCell(caRisk)} | ${escapeMarkdownCell(cert.automation)} | **${cert.status}** |`,
    );
  }

  if (report.findings.length > 0) {
    lines.push(``, `## Findings (${report.findings.length})`, ``);
    for (const f of report.findings) {
      lines.push(
        `- **[${f.severity}] \`${f.ruleId}\`** (\`${escapeMarkdownCell(f.subject)}\` · \`${escapeMarkdownCell(f.source)}\`): ${f.message}`,
      );
      lines.push(`  - *Fix:* ${f.remediation}`);
    }
  } else {
    lines.push(``, `## Findings`, ``, `No policy violations or operational warnings detected.`);
  }

  lines.push(
    ``,
    `## Auto-Remediation Snippet (\`cert-manager\` Kubernetes YAML)`,
    ``,
    '```yaml',
    report.remediationPlan.certManagerYaml,
    '```',
  );

  return lines.join('\n');
}
