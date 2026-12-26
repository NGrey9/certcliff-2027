import crypto, { type KeyObject } from 'node:crypto';

// ============================================================================
// Pure Node 24 RFC 5280 ASN.1 DER X.509 v3 Certificate Generator (Tests Only)
// Generates ephemeral keys in-memory — ZERO static private keys in repository.
// ============================================================================

function derLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

function derSequence(items: Buffer[]): Buffer {
  return derTag(0x30, Buffer.concat(items));
}

function derSet(items: Buffer[]): Buffer {
  return derTag(0x31, Buffer.concat(items));
}

function derInteger(buf: Buffer): Buffer {
  let trimmed = buf;
  while (trimmed.length > 1 && trimmed[0] === 0x00 && (trimmed[1]! & 0x80) === 0) {
    trimmed = trimmed.subarray(1);
  }
  if ((trimmed[0]! & 0x80) !== 0) {
    trimmed = Buffer.concat([Buffer.from([0x00]), trimmed]);
  }
  return derTag(0x02, trimmed);
}

function derBoolean(val: boolean): Buffer {
  return derTag(0x01, Buffer.from([val ? 0xff : 0x00]));
}

function derOctetString(buf: Buffer): Buffer {
  return derTag(0x04, buf);
}

function derBitString(buf: Buffer): Buffer {
  return derTag(0x03, Buffer.concat([Buffer.from([0x00]), buf]));
}

function derNull(): Buffer {
  return Buffer.from([0x05, 0x00]);
}

function derOid(oidStr: string): Buffer {
  const parts = oidStr.split('.').map((p) => Number.parseInt(p, 10));
  const out: number[] = [parts[0]! * 40 + parts[1]!];
  for (let i = 2; i < parts.length; i++) {
    let val = parts[i]!;
    if (val === 0) {
      out.push(0);
      continue;
    }
    const chunks: number[] = [];
    while (val > 0) {
      chunks.unshift(val & 0x7f);
      val >>>= 7;
    }
    for (let c = 0; c < chunks.length; c++) {
      out.push(c === chunks.length - 1 ? chunks[c]! : chunks[c]! | 0x80);
    }
  }
  return derTag(0x06, Buffer.from(out));
}

function derUtf8String(str: string): Buffer {
  return derTag(0x0c, Buffer.from(str, 'utf8'));
}

function derTime(date: Date): Buffer {
  const year = date.getUTCFullYear();
  const pad2 = (n: number) => String(n).padStart(2, '0');
  const rest =
    pad2(date.getUTCMonth() + 1) +
    pad2(date.getUTCDate()) +
    pad2(date.getUTCHours()) +
    pad2(date.getUTCMinutes()) +
    pad2(date.getUTCSeconds()) +
    'Z';
  if (year >= 1950 && year <= 2049) {
    return derTag(0x17, Buffer.from(pad2(year % 100) + rest, 'ascii'));
  }
  return derTag(0x18, Buffer.from(String(year) + rest, 'ascii'));
}

function derDistinguishedName(fields: { cn: string; o?: string }): Buffer {
  const rdns: Buffer[] = [];
  if (fields.o) {
    rdns.push(derSet([derSequence([derOid('2.5.4.10'), derUtf8String(fields.o)])]));
  }
  rdns.push(derSet([derSequence([derOid('2.5.4.3'), derUtf8String(fields.cn)])]));
  return derSequence(rdns);
}

export type KeySpec = 'ec-p256' | 'ec-p384' | 'rsa-2048' | 'rsa-3072' | 'rsa-1024';

export interface GeneratedKeyPair {
  spec: KeySpec;
  publicKey: KeyObject;
  privateKey: KeyObject;
}

export function generateEphemeralKeyPair(spec: KeySpec): GeneratedKeyPair {
  if (spec === 'ec-p256') {
    const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    return { spec, ...pair };
  }
  if (spec === 'ec-p384') {
    const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    return { spec, ...pair };
  }
  const bits = spec === 'rsa-3072' ? 3072 : spec === 'rsa-1024' ? 1024 : 2048;
  const pair = crypto.generateKeyPairSync('rsa', { modulusLength: bits });
  return { spec, ...pair };
}

function sigAlgorithmDer(signerSpec: KeySpec, forceHash?: 'sha1' | 'sha256' | 'sha384'): {
  der: Buffer;
  nodeHash: string;
} {
  if (signerSpec === 'ec-p256' || signerSpec === 'ec-p384') {
    if (forceHash === 'sha1') {
      return { der: derSequence([derOid('1.2.840.10045.4.1')]), nodeHash: 'sha1' };
    }
    if (forceHash === 'sha256' || (!forceHash && signerSpec === 'ec-p256')) {
      return { der: derSequence([derOid('1.2.840.10045.4.3.2')]), nodeHash: 'sha256' };
    }
    return { der: derSequence([derOid('1.2.840.10045.4.3.3')]), nodeHash: 'sha384' };
  }
  if (forceHash === 'sha1') {
    return { der: derSequence([derOid('1.2.840.113549.1.1.5'), derNull()]), nodeHash: 'sha1' };
  }
  if (forceHash === 'sha384') {
    return { der: derSequence([derOid('1.2.840.113549.1.1.12'), derNull()]), nodeHash: 'sha384' };
  }
  return { der: derSequence([derOid('1.2.840.113549.1.1.11'), derNull()]), nodeHash: 'sha256' };
}

export interface GenerateCertParams {
  subjectCn: string;
  subjectOrg?: string;
  issuerCn?: string;
  issuerOrg?: string;
  keyPair: GeneratedKeyPair;
  issuerKeyPair?: GeneratedKeyPair;
  notBefore: Date;
  notAfter: Date;
  isCa?: boolean;
  sans?: string[];
  forceHash?: 'sha1' | 'sha256' | 'sha384';
}

export function createEphemeralX509Pem(params: GenerateCertParams): string {
  const signer = params.issuerKeyPair ?? params.keyPair;
  const sig = sigAlgorithmDer(signer.spec, params.forceHash);

  const version = derTag(0xa0, derInteger(Buffer.from([0x02]))); // v3
  const serial = derInteger(crypto.randomBytes(12));
  const issuer = derDistinguishedName({
    cn: params.issuerCn ?? params.subjectCn,
    o: params.issuerOrg ?? params.subjectOrg,
  });
  const validity = derSequence([derTime(params.notBefore), derTime(params.notAfter)]);
  const subject = derDistinguishedName({
    cn: params.subjectCn,
    o: params.subjectOrg,
  });
  const spki = params.keyPair.publicKey.export({ type: 'spki', format: 'der' }) as Buffer;

  const extensions: Buffer[] = [];
  // BasicConstraints (OID 2.5.29.19)
  const bcValue = params.isCa ? derSequence([derBoolean(true)]) : derSequence([]);
  extensions.push(
    derSequence([
      derOid('2.5.29.19'),
      derBoolean(true),
      derOctetString(bcValue),
    ]),
  );

  // SubjectAltName (OID 2.5.29.17)
  if (params.sans && params.sans.length > 0) {
    const sanItems = params.sans.map((name) => derTag(0x82, Buffer.from(name, 'ascii')));
    extensions.push(
      derSequence([
        derOid('2.5.29.17'),
        derOctetString(derSequence(sanItems)),
      ]),
    );
  }

  const extWrapper = derTag(0xa3, derSequence(extensions));
  const tbs = derSequence([version, serial, sig.der, issuer, validity, subject, spki, extWrapper]);
  const signature = crypto.sign(sig.nodeHash, tbs, signer.privateKey);
  const fullCertDer = derSequence([tbs, sig.der, derBitString(signature)]);

  const b64 = fullCertDer.toString('base64');
  const wrapped = b64.match(/.{1,64}/g)?.join('\n') ?? b64;
  return `-----BEGIN CERTIFICATE-----\n${wrapped}\n-----END CERTIFICATE-----\n`;
}

export function buildSignedChainPem(options: {
  caKeySpec: KeySpec;
  leafKeySpec: KeySpec;
  leafDays: number;
  leafCn: string;
  caCn: string;
  caOrg?: string;
  sans?: string[];
  notBefore?: Date;
  forceHash?: 'sha1' | 'sha256' | 'sha384';
}): { fullchainPem: string; leafPem: string; caPem: string } {
  const notBefore = options.notBefore ?? new Date('2026-12-01T00:00:00.000Z');
  const caNotAfter = new Date(notBefore.getTime() + 1825 * 86_400_000);
  const leafNotAfter = new Date(notBefore.getTime() + options.leafDays * 86_400_000);

  const caKey = generateEphemeralKeyPair(options.caKeySpec);
  const leafKey = generateEphemeralKeyPair(options.leafKeySpec);

  const caPem = createEphemeralX509Pem({
    subjectCn: options.caCn,
    subjectOrg: options.caOrg ?? 'Test PKI Authority',
    keyPair: caKey,
    notBefore,
    notAfter: caNotAfter,
    isCa: true,
  });

  const leafPem = createEphemeralX509Pem({
    subjectCn: options.leafCn,
    issuerCn: options.caCn,
    issuerOrg: options.caOrg ?? 'Test PKI Authority',
    keyPair: leafKey,
    issuerKeyPair: caKey,
    notBefore,
    notAfter: leafNotAfter,
    isCa: false,
    sans: options.sans ?? [options.leafCn],
    forceHash: options.forceHash,
  });

  return {
    fullchainPem: `${leafPem}${caPem}`,
    leafPem,
    caPem,
  };
}
