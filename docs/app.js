/* ==========================================================================
   CertCliff 2027 — Zero-Install Client-Side Browser Workbench
   Strict CSP · Zero CDN · Safe DOM-only rendering · Exact BigInt math
   Dual-mode: browser DOM UI + Node.js unit-test exports
   ========================================================================== */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) {
    module.exports = api;
  }
  if (root && typeof root === 'object') {
    root.CertCliffWorkbench = api;
  }
  if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', function () {
        api.initSite(document);
      });
    } else {
      api.initSite(document);
    }
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const WORKBENCH_VERSION = '1.0.0';
  const MS_PER_DAY = 86400000;
  const CLIFF_DATE_UTC = '2027-03-15T00:00:00Z';
  const OID_P256 = '1.2.840.10045.3.1.7';
  const OID_P384 = '1.3.132.0.34';
  const OID_P521 = '1.3.132.0.35';
  const OID_SECP256K1 = '1.3.132.0.10';
  const OID_RSA = '1.2.840.113549.1.1.1';
  const OID_ED25519 = '1.3.101.112';
  const OID_EXT_BASIC_CONSTRAINTS = '2.5.29.19';
  const OID_EXT_SAN = '2.5.29.17';
  const OID_CN = '2.5.4.3';
  const OID_ORG = '2.5.4.10';

  const LEGACY_ROOT_REGEXES = [
    { re: /\bentrust(?:\.net)?\b|\baffirmtrust\b/i, label: 'Entrust / AffirmTrust legacy root' },
    { re: /\bcamerfirma\b|\bchambers of commerce root\b/i, label: 'Camerfirma legacy root' },
    { re: /\bchunghwa\b|\bepki root certification authority\b/i, label: 'Chunghwa Telecom legacy root' },
    { re: /\bnetlock\b.*\barany\b/i, label: 'NetLock Arany legacy root' },
    { re: /\bsymantec\b|\bverisign\b|\bwosign\b|\bstartcom\b|\bcnnic\b|\btrustcor\b/i, label: 'Distrusted legacy WebPKI root' },
  ];

  const PRESETS = {
    legacy398: {
      id: 'legacy398',
      label: 'Legacy 398-Day Enterprise Fleet (CRITICAL Cliff Breach)',
      data: {
        fleetName: 'Legacy 398-Day Enterprise Fleet',
        certificates: [
          {
            id: 'legacy-edge-01',
            commonName: 'checkout.enterprise-corp.example',
            sans: ['checkout.enterprise-corp.example', '*.enterprise-corp.example'],
            validFrom: '2026-01-15T00:00:00Z',
            validTo: '2027-02-17T00:00:00Z',
            keyAlgorithm: 'RSA-2048',
            signatureAlgorithm: 'sha256WithRSAEncryption',
            issuer: 'Entrust Certification Authority - L1K',
            issuerKeyAlgorithm: 'ECDSA P-256 (secp256r1)',
            caCurveOid: OID_P256,
            automation: 'manual',
            acmeAri: false,
          },
          {
            id: 'legacy-api-02',
            commonName: 'api.enterprise-corp.example',
            sans: ['api.enterprise-corp.example'],
            validFrom: '2026-02-01T00:00:00Z',
            validTo: '2027-03-06T00:00:00Z',
            keyAlgorithm: 'ECDSA P-256 (secp256r1)',
            signatureAlgorithm: 'ecdsa-with-SHA256',
            issuer: 'Legacy Intermediate CA G2 (P-256)',
            issuerKeyAlgorithm: 'ECDSA P-256 (secp256r1)',
            caCurveOid: OID_P256,
            automation: 'manual',
            acmeAri: false,
          },
          {
            id: 'legacy-billing-03',
            commonName: 'billing.enterprise-corp.example',
            sans: ['billing.enterprise-corp.example'],
            validFrom: '2026-03-01T00:00:00Z',
            validTo: '2027-04-03T00:00:00Z',
            keyAlgorithm: 'RSA-2048',
            signatureAlgorithm: 'sha256WithRSAEncryption',
            issuer: 'Global Legacy Intermediate CA',
            issuerKeyAlgorithm: 'RSA-2048',
            automation: 'manual',
            acmeAri: false,
          },
          {
            id: 'legacy-cdn-04',
            commonName: 'cdn.enterprise-corp.example',
            sans: ['*.cdn.enterprise-corp.example', 'cdn.enterprise-corp.example'],
            validFrom: '2026-02-10T00:00:00Z',
            validTo: '2027-03-15T00:00:00Z',
            keyAlgorithm: 'RSA-2048',
            signatureAlgorithm: 'sha256WithRSAEncryption',
            issuer: 'Partner Intermediate CA (P-256)',
            issuerKeyAlgorithm: 'ECDSA P-256 (secp256r1)',
            caCurveOid: OID_P256,
            automation: 'manual',
            acmeAri: false,
          },
        ],
      },
    },
    mixed200: {
      id: 'mixed200',
      label: 'Mixed 200-Day + Manual Renewals (At Risk for 15/03/2027)',
      data: {
        fleetName: 'Mixed 200-Day + Manual Renewals',
        certificates: [
          {
            id: 'mix-web-01',
            commonName: 'www.midmarket-saas.example',
            sans: ['www.midmarket-saas.example', 'midmarket-saas.example'],
            validFrom: '2026-10-01T00:00:00Z',
            validTo: '2027-04-19T00:00:00Z',
            keyAlgorithm: 'ECDSA P-384 (secp384r1)',
            signatureAlgorithm: 'ecdsa-with-SHA384',
            issuer: 'Commercial TLS CA R3 (RSA-3072)',
            issuerKeyAlgorithm: 'RSA-3072',
            automation: 'manual',
            acmeAri: false,
          },
          {
            id: 'mix-api-02',
            commonName: 'api.midmarket-saas.example',
            sans: ['api.midmarket-saas.example'],
            validFrom: '2026-11-01T00:00:00Z',
            validTo: '2027-04-30T00:00:00Z',
            keyAlgorithm: 'ECDSA P-256 (secp256r1)',
            signatureAlgorithm: 'ecdsa-with-SHA256',
            issuer: 'Cloud Edge Intermediate CA (P-256)',
            issuerKeyAlgorithm: 'ECDSA P-256 (secp256r1)',
            caCurveOid: OID_P256,
            automation: 'cert-manager',
            acmeAri: false,
          },
          {
            id: 'mix-admin-03',
            commonName: 'admin.midmarket-saas.example',
            sans: ['admin.midmarket-saas.example'],
            validFrom: '2026-11-15T00:00:00Z',
            validTo: '2027-02-13T00:00:00Z',
            keyAlgorithm: 'RSA-2048',
            signatureAlgorithm: 'sha256WithRSAEncryption',
            issuer: 'Let\'s Encrypt R11 (RSA-3072)',
            issuerKeyAlgorithm: 'RSA-3072',
            automation: 'manual',
            acmeAri: false,
          },
        ],
      },
    },
    acmeReady60: {
      id: 'acmeReady60',
      label: 'Automated ACME 60-Day Fleet (100/100 SC-081v3 Ready)',
      data: {
        fleetName: 'Automated ACME 60-Day Fleet',
        certificates: [
          {
            id: 'acme-api-01',
            commonName: 'api.veristack-ready.example',
            sans: ['api.veristack-ready.example', 'edge.veristack-ready.example'],
            validFrom: '2026-12-01T00:00:00Z',
            validTo: '2027-01-30T00:00:00Z',
            keyAlgorithm: 'ECDSA P-384 (secp384r1)',
            signatureAlgorithm: 'ecdsa-with-SHA384',
            issuer: 'Let\'s Encrypt E6 (ECDSA P-384)',
            issuerKeyAlgorithm: 'ECDSA P-384 (secp384r1)',
            automation: 'cert-manager',
            acmeAri: true,
          },
          {
            id: 'acme-app-02',
            commonName: 'app.veristack-ready.example',
            sans: ['app.veristack-ready.example'],
            validFrom: '2026-12-10T00:00:00Z',
            validTo: '2027-01-24T00:00:00Z',
            keyAlgorithm: 'ECDSA P-384 (secp384r1)',
            signatureAlgorithm: 'ecdsa-with-SHA384',
            issuer: 'Google Trust Services WE2 (P-384)',
            issuerKeyAlgorithm: 'ECDSA P-384 (secp384r1)',
            automation: 'caddy',
            acmeAri: true,
          },
          {
            id: 'acme-auth-03',
            commonName: 'auth.veristack-ready.example',
            sans: ['auth.veristack-ready.example'],
            validFrom: '2026-12-15T00:00:00Z',
            validTo: '2027-01-29T00:00:00Z',
            keyAlgorithm: 'RSA-3072',
            signatureAlgorithm: 'sha256WithRSAEncryption',
            issuer: 'Let\'s Encrypt R11 (RSA-3072)',
            issuerKeyAlgorithm: 'RSA-3072',
            automation: 'acme-ari',
            acmeAri: true,
          },
        ],
      },
    },
  };

  // ========================================================================
  // Pure Client-Side ASN.1 DER X.509 Parser (zero external libs)
  // ========================================================================

  function base64ToBytes(b64) {
    const clean = b64.replace(/[^A-Za-z0-9+/=]/g, '');
    if (typeof atob === 'function') {
      const bin = atob(clean);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    }
    return new Uint8Array(Buffer.from(clean, 'base64'));
  }

  function bytesToAscii(bytes, start, end) {
    let s = '';
    for (let i = start; i < end; i++) s += String.fromCharCode(bytes[i]);
    return s;
  }

  function readDerNode(buf, offset) {
    if (offset >= buf.length) return null;
    const tag = buf[offset];
    let pos = offset + 1;
    if (pos >= buf.length) return null;
    const firstLen = buf[pos++];
    let length = 0;
    if ((firstLen & 0x80) === 0) {
      length = firstLen;
    } else {
      const count = firstLen & 0x7f;
      if (count === 0 || count > 4 || pos + count > buf.length) return null;
      for (let i = 0; i < count; i++) length = (length << 8) | buf[pos++];
    }
    const end = pos + length;
    if (end > buf.length) return null;
    return { tag: tag, start: offset, valueStart: pos, length: length, end: end };
  }

  function readDerChildren(buf, node) {
    const out = [];
    let cursor = node.valueStart;
    while (cursor < node.end) {
      const child = readDerNode(buf, cursor);
      if (!child || child.end > node.end) break;
      out.push(child);
      cursor = child.end;
    }
    return out;
  }

  function decodeOid(buf, start, end) {
    if (start >= end) return '';
    const first = buf[start];
    const parts = [Math.floor(first / 40), first % 40];
    let val = 0;
    for (let i = start + 1; i < end; i++) {
      const b = buf[i];
      val = (val << 7) | (b & 0x7f);
      if ((b & 0x80) === 0) {
        parts.push(val);
        val = 0;
      }
    }
    return parts.join('.');
  }

  function parseAsn1Time(buf, node) {
    const raw = bytesToAscii(buf, node.valueStart, node.end);
    if (node.tag === 0x17 && raw.length >= 13) {
      const yy = parseInt(raw.slice(0, 2), 10);
      const yyyy = yy >= 50 ? 1900 + yy : 2000 + yy;
      return new Date(
        yyyy + '-' + raw.slice(2, 4) + '-' + raw.slice(4, 6) + 'T' + raw.slice(6, 8) + ':' + raw.slice(8, 10) + ':' + raw.slice(10, 12) + 'Z',
      );
    }
    if (node.tag === 0x18 && raw.length >= 15) {
      return new Date(
        raw.slice(0, 4) + '-' + raw.slice(4, 6) + '-' + raw.slice(6, 8) + 'T' + raw.slice(8, 10) + ':' + raw.slice(10, 12) + ':' + raw.slice(12, 14) + 'Z',
      );
    }
    return null;
  }

  function parseDistinguishedName(buf, nameNode) {
    const rdns = readDerChildren(buf, nameNode);
    const parts = [];
    let cn = '';
    for (let i = 0; i < rdns.length; i++) {
      const setChildren = readDerChildren(buf, rdns[i]);
      for (let j = 0; j < setChildren.length; j++) {
        const kv = readDerChildren(buf, setChildren[j]);
        if (kv.length >= 2 && kv[0].tag === 0x06) {
          const oid = decodeOid(buf, kv[0].valueStart, kv[0].end);
          const val = bytesToAscii(buf, kv[1].valueStart, kv[1].end);
          if (oid === OID_CN) {
            cn = val;
            parts.push('CN=' + val);
          } else if (oid === OID_ORG) {
            parts.push('O=' + val);
          }
        }
      }
    }
    return { full: parts.join(', ') || 'Unknown', cn: cn || parts[0] || 'unknown' };
  }

  function parseRsaBitLength(buf, bitStringNode) {
    if (!bitStringNode || bitStringNode.tag !== 0x03 || bitStringNode.length < 4) return null;
    // Skip unused-bits octet (0x00)
    const innerSeq = readDerNode(buf, bitStringNode.valueStart + 1);
    if (!innerSeq || innerSeq.tag !== 0x30) return null;
    const parts = readDerChildren(buf, innerSeq);
    if (!parts[0] || parts[0].tag !== 0x02) return null;
    let start = parts[0].valueStart;
    while (start < parts[0].end && buf[start] === 0x00) start++;
    return (parts[0].end - start) * 8;
  }

  function parseSinglePemCert(pemBlock, idx) {
    const body = pemBlock
      .replace(/-----BEGIN CERTIFICATE-----/g, '')
      .replace(/-----END CERTIFICATE-----/g, '')
      .replace(/\s+/g, '');
    const der = base64ToBytes(body);
    const root = readDerNode(der, 0);
    if (!root || root.tag !== 0x30) throw new Error('Invalid ASN.1 DER certificate #' + (idx + 1));
    const top = readDerChildren(der, root);
    if (top.length < 2) throw new Error('Truncated X.509 certificate #' + (idx + 1));
    const tbs = top[0];
    const sigAlgSeq = top[1];
    const tbsKids = readDerChildren(der, tbs);
    let offset = 0;
    if (tbsKids[0] && tbsKids[0].tag === 0xa0) offset = 1;

    const issuerNode = tbsKids[offset + 2];
    const validityNode = tbsKids[offset + 3];
    const subjectNode = tbsKids[offset + 4];
    const spkiNode = tbsKids[offset + 5];

    if (!issuerNode || !validityNode || !subjectNode || !spkiNode) {
      throw new Error('Malformed TBSCertificate structure in PEM #' + (idx + 1));
    }

    const issuerDn = parseDistinguishedName(der, issuerNode);
    const subjectDn = parseDistinguishedName(der, subjectNode);
    const valKids = readDerChildren(der, validityNode);
    const validFrom = valKids[0] ? parseAsn1Time(der, valKids[0]) : null;
    const validTo = valKids[1] ? parseAsn1Time(der, valKids[1]) : null;
    if (!validFrom || !validTo) throw new Error('Unable to parse validity timestamps in PEM #' + (idx + 1));

    let sigOid = null;
    if (sigAlgSeq && sigAlgSeq.tag === 0x30) {
      const sigKids = readDerChildren(der, sigAlgSeq);
      if (sigKids[0] && sigKids[0].tag === 0x06) {
        sigOid = decodeOid(der, sigKids[0].valueStart, sigKids[0].end);
      }
    }

    const spkiKids = readDerChildren(der, spkiNode);
    const keyAlgKids = spkiKids[0] ? readDerChildren(der, spkiKids[0]) : [];
    const pubKeyOid = keyAlgKids[0] && keyAlgKids[0].tag === 0x06 ? decodeOid(der, keyAlgKids[0].valueStart, keyAlgKids[0].end) : null;
    const curveOid = keyAlgKids[1] && keyAlgKids[1].tag === 0x06 ? decodeOid(der, keyAlgKids[1].valueStart, keyAlgKids[1].end) : null;

    let keyAlgorithm = 'Unknown';
    let keyBits = null;
    if (pubKeyOid === OID_RSA) {
      keyBits = parseRsaBitLength(der, spkiKids[1]);
      keyAlgorithm = keyBits ? 'RSA-' + keyBits : 'RSA';
    } else if (curveOid === OID_P256) {
      keyAlgorithm = 'ECDSA P-256 (secp256r1)';
      keyBits = 256;
    } else if (curveOid === OID_P384) {
      keyAlgorithm = 'ECDSA P-384 (secp384r1)';
      keyBits = 384;
    } else if (curveOid === OID_P521) {
      keyAlgorithm = 'ECDSA P-521 (secp521r1)';
      keyBits = 521;
    } else if (curveOid === OID_SECP256K1) {
      keyAlgorithm = 'ECDSA secp256k1';
      keyBits = 256;
    } else if (pubKeyOid === OID_ED25519) {
      keyAlgorithm = 'Ed25519';
      keyBits = 256;
    }

    let isCa = false;
    const sans = [];
    for (let k = offset + 6; k < tbsKids.length; k++) {
      if (tbsKids[k].tag === 0xa3) {
        const extWrapper = readDerChildren(der, tbsKids[k]);
        const extList = extWrapper[0] ? readDerChildren(der, extWrapper[0]) : [];
        for (let e = 0; e < extList.length; e++) {
          const extParts = readDerChildren(der, extList[e]);
          if (extParts.length < 2 || extParts[0].tag !== 0x06) continue;
          const extOid = decodeOid(der, extParts[0].valueStart, extParts[0].end);
          const octet = extParts[extParts.length - 1];
          if (!octet || octet.tag !== 0x04) continue;
          const inner = readDerNode(der, octet.valueStart);
          if (!inner) continue;
          if (extOid === OID_EXT_BASIC_CONSTRAINTS && inner.tag === 0x30) {
            const bcParts = readDerChildren(der, inner);
            if (bcParts[0] && bcParts[0].tag === 0x01 && der[bcParts[0].valueStart] !== 0) {
              isCa = true;
            }
          } else if (extOid === OID_EXT_SAN && inner.tag === 0x30) {
            const sanItems = readDerChildren(der, inner);
            for (let s = 0; s < sanItems.length; s++) {
              const item = sanItems[s];
              if (item.tag === 0x82 || item.tag === 0x86 || item.tag === 0x81) {
                sans.push(bytesToAscii(der, item.valueStart, item.end));
              } else if (item.tag === 0x87 && item.length === 4) {
                sans.push(
                  der[item.valueStart] + '.' + der[item.valueStart + 1] + '.' + der[item.valueStart + 2] + '.' + der[item.valueStart + 3],
                );
              }
            }
          }
        }
      }
    }

    const sigMap = {
      '1.2.840.113549.1.1.4': 'md5WithRSAEncryption',
      '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
      '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
      '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
      '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
      '1.2.840.10045.4.1': 'ecdsa-with-SHA1',
      '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
      '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
      '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
    };

    const isSelfSigned = subjectDn.full === issuerDn.full;
    return {
      id: 'pem-' + (idx + 1),
      commonName: subjectDn.cn,
      subject: subjectDn.full,
      issuer: issuerDn.full,
      sans: sans,
      validFrom: validFrom.toISOString(),
      validTo: validTo.toISOString(),
      keyAlgorithm: keyAlgorithm,
      keyBits: keyBits,
      curveOid: curveOid,
      signatureAlgorithm: (sigOid && sigMap[sigOid]) || sigOid || 'unknown',
      isCa: isCa,
      role: isCa ? (isSelfSigned ? 'root-ca' : 'intermediate-ca') : 'leaf',
      automation: isCa ? 'ca-managed' : 'manual',
      acmeAri: isCa,
      source: 'pasted.pem',
    };
  }

  function parsePemInput(text) {
    const blocks = text.match(/-----BEGIN CERTIFICATE-----[\r\n]+[\s\S]*?-----END CERTIFICATE-----/g) || [];
    if (blocks.length === 0) throw new Error('No PEM certificate blocks found.');
    const parsed = blocks.map(function (b, idx) {
      return parseSinglePemCert(b, idx);
    });
    // Propagate CA P-256 chain detection to leaves in the same pasted bundle
    const p256Cas = parsed.filter(function (c) {
      return c.isCa && c.curveOid === OID_P256;
    });
    if (p256Cas.length > 0) {
      for (let i = 0; i < parsed.length; i++) {
        if (!parsed[i].isCa) {
          parsed[i].issuerKeyAlgorithm = p256Cas[0].keyAlgorithm;
          parsed[i].caCurveOid = OID_P256;
        }
      }
    }
    return parsed;
  }

  function parseUserInput(rawText) {
    const trimmed = String(rawText || '').trim();
    if (!trimmed) {
      throw new Error('Input is empty. Choose a preset or paste JSON certificate inventory / PEM certificates.');
    }
    if (trimmed.indexOf('-----BEGIN CERTIFICATE-----') !== -1) {
      return { mode: 'pem', items: parsePemInput(trimmed) };
    }
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      throw new Error('Invalid JSON input: ' + (err && err.message ? err.message : String(err)));
    }
    if (Array.isArray(parsed)) return { mode: 'json', items: parsed };
    if (parsed && typeof parsed === 'object') {
      if (Array.isArray(parsed.certificates)) return { mode: 'json', items: parsed.certificates };
      if (Array.isArray(parsed.fleet)) return { mode: 'json', items: parsed.fleet };
      if (parsed.commonName || parsed.domain || parsed.validFrom || parsed.lifetimeDays) {
        return { mode: 'json', items: [parsed] };
      }
    }
    throw new Error('Expected a JSON array, { "certificates": [...] }, or PEM certificate blocks.');
  }

  // ========================================================================
  // Analysis Engine & BigInt Calculator (mirrors src/core/cert-analyzer.ts)
  // ========================================================================

  function isP256Algo(algo, curveOid) {
    if (curveOid === OID_P256) return true;
    return /\b(?:p-?256|secp256r1|prime256v1|1\.2\.840\.10045\.3\.1\.7)\b/i.test(String(algo || ''));
  }

  function resolveThresholdDays(cutoffStr) {
    if (cutoffStr >= '2029-03-15') return 47;
    if (cutoffStr >= '2027-03-15') return 100;
    return 200;
  }

  function ceilDivBigInt(num, den) {
    if (den <= 0n || num <= 0n) return 0n;
    return (num + den - 1n) / den;
  }

  function formatCentsUsd(cents) {
    const neg = cents < 0n;
    const abs = neg ? -cents : cents;
    const dollars = abs / 100n;
    const rem = abs % 100n;
    const formatted = dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
    return (neg ? '-' : '') + '$' + formatted + '.' + rem.toString().padStart(2, '0');
  }

  function calculateBigIntWorkload(certs, calcOptions) {
    const opts = calcOptions || {};
    const outagePerHourCents = BigInt(Math.max(0, Math.round(Number(opts.outageCostPerHourUsd || 15000) * 100)));
    const ratePerHourCents = BigInt(Math.max(0, Math.round(Number(opts.engineerHourlyRateUsd || 120) * 100)));
    const minsPerManual = BigInt(Math.max(1, Math.round(Number(opts.manualMinutesPerRenewal || 45))));
    const avgOutageHrs = BigInt(Math.max(1, Math.round(Number(opts.avgOutageHoursPerIncident || 3))));

    const leaves = certs.filter(function (c) { return !c.isCa; });
    const manuals = leaves.filter(function (c) { return c.isManualRenewal; });

    let renewalsBaseline = 0n;
    for (let i = 0; i < leaves.length; i++) {
      const safeDays = BigInt(Math.max(1, Math.round(leaves[i].lifetimeDays)));
      renewalsBaseline += ceilDivBigInt(365n, safeDays);
    }

    const leafCount = BigInt(leaves.length);
    const manualCount = BigInt(manuals.length);
    const cycles2027 = ceilDivBigInt(365n, 67n);
    const cycles2029 = ceilDivBigInt(365n, 31n);

    const renewals2027 = leafCount * cycles2027;
    const renewals2029 = leafCount * cycles2029;
    const manualRenewals2027 = manualCount * cycles2027;
    const manualRenewals2029 = manualCount * cycles2029;

    const manualMins2027 = manualRenewals2027 * minsPerManual;
    const manualMins2029 = manualRenewals2029 * minsPerManual;
    const laborCents2027 = (manualMins2027 * ratePerHourCents) / 60n;
    const laborCents2029 = (manualMins2029 * ratePerHourCents) / 60n;

    const incidentCostCents = outagePerHourCents * avgOutageHrs;
    let riskBps = 0n;
    for (let j = 0; j < certs.length; j++) {
      const c = certs[j];
      const hardBlock = c.findings.some(function (f) {
        return f.ruleId === 'CC-CHROME164-P256-CA' || f.ruleId === 'CC-CHROME-LEGACY-ROOT' || f.ruleId === 'CC-X509-EXPIRED';
      });
      const lifeCliff = c.findings.some(function (f) {
        return f.ruleId === 'CC-SC081-100D' || f.ruleId === 'CC-SC081-200D';
      });
      if (hardBlock) riskBps += 10000n;
      else if (lifeCliff) riskBps += c.isManualRenewal ? 3500n : 1500n;
    }
    riskBps += manualRenewals2027 * 400n;

    const outageExposureCents2027 = (riskBps * incidentCostCents) / 10000n;
    const annualSavingsCents = ((laborCents2027 + outageExposureCents2027) * 92n) / 100n;

    return {
      renewalsBaseline: renewalsBaseline,
      renewals2027: renewals2027,
      renewals2029: renewals2029,
      manualRenewals2027: manualRenewals2027,
      manualRenewals2029: manualRenewals2029,
      manualHours2027: (manualMins2027 + 30n) / 60n,
      manualHours2029: (manualMins2029 + 30n) / 60n,
      laborCents2027: laborCents2027,
      laborCents2029: laborCents2029,
      outageExposureCents2027: outageExposureCents2027,
      annualSavingsCents: annualSavingsCents,
      laborUsd2027: formatCentsUsd(laborCents2027),
      laborUsd2029: formatCentsUsd(laborCents2029),
      outageExposureUsd2027: formatCentsUsd(outageExposureCents2027),
      annualSavingsUsd: formatCentsUsd(annualSavingsCents),
    };
  }

  function sanitizeHost(raw) {
    const cleaned = String(raw || '').trim().replace(/[^a-zA-Z0-9.*-]/g, '');
    return cleaned && cleaned.indexOf('.') !== -1 ? cleaned : '';
  }

  function generateRemediationSnippets(certs, activeMaxDays) {
    const domainSet = {};
    const domains = [];
    for (let i = 0; i < certs.length; i++) {
      if (certs[i].isCa) continue;
      const list = certs[i].sans.length > 0 ? certs[i].sans : [certs[i].commonName];
      for (let j = 0; j < list.length; j++) {
        const h = sanitizeHost(list[j]);
        if (h && !domainSet[h]) {
          domainSet[h] = true;
          domains.push(h);
        }
      }
    }
    const targetDomains = domains.length > 0 ? domains.slice(0, 10) : ['api.example.com', 'app.example.com'];
    const durationDays = activeMaxDays <= 47 ? 30 : 60;
    const renewBeforeDays = Math.max(7, Math.floor(durationDays / 3));
    const hasWildcard = targetDomains.some(function (d) { return d.indexOf('*.') === 0; });

    const certManagerYaml = [
      '# CertCliff 2027 Auto-Remediation — SC-081v3 (' + durationDays + 'd) + Chrome 164+ ECDSA P-384',
      'apiVersion: cert-manager.io/v1',
      'kind: ClusterIssuer',
      'metadata:',
      '  name: acme-sc081v3-p384',
      '  annotations:',
      '    certcliff.dev/acme-ari: "true"',
      'spec:',
      '  acme:',
      '    server: https://acme-v02.api.letsencrypt.org/directory',
      '    email: sre-tls@example.com',
      '    privateKeySecretRef:',
      '      name: acme-sc081v3-p384-account-key',
      '    solvers:',
      hasWildcard
        ? '      - dns01:\n          cloudflare:\n            apiTokenSecretRef:\n              name: cloudflare-dns01-token\n              key: api-token'
        : '      - http01:\n          ingress:\n            ingressClassName: nginx',
      '---',
      'apiVersion: cert-manager.io/v1',
      'kind: Certificate',
      'metadata:',
      '  name: fleet-tls-sc081v3',
      '  namespace: production',
      '  annotations:',
      '    certcliff.dev/acme-ari: "true"',
      'spec:',
      '  secretName: fleet-tls-sc081v3-secret',
      '  duration: ' + (durationDays * 24) + 'h',
      '  renewBefore: ' + (renewBeforeDays * 24) + 'h',
      '  issuerRef:',
      '    name: acme-sc081v3-p384',
      '    kind: ClusterIssuer',
      '  privateKey:',
      '    algorithm: ECDSA',
      '    size: 384',
      '    rotationPolicy: Always',
      '  dnsNames:',
    ]
      .concat(targetDomains.map(function (d) { return '    - "' + d + '"'; }))
      .join('\n');

    const caddyfile = [
      '# CertCliff 2027 Caddyfile — Native ACME ARI (RFC 9773) + ECDSA P-384',
      '{',
      '  email sre-tls@example.com',
      '  key_type p384',
      '}',
      '',
    ]
      .concat(
        targetDomains.map(function (d) {
          return d + ' {\n  tls {\n    key_type p384\n    protocols tls1.2 tls1.3\n  }\n  reverse_proxy 127.0.0.1:8080\n}';
        }),
      )
      .join('\n\n');

    const primary = targetDomains[0];
    const nginxSnippet = [
      '# CertCliff 2027 Nginx + acme.sh (' + durationDays + 'd cadence, ECDSA P-384)',
      'acme.sh --issue \\',
      targetDomains.map(function (d) { return '  -d "' + d + '" \\'; }).join('\n'),
      '  --keylength ec-384 \\',
      '  --days ' + durationDays + ' \\',
      '  ' + (hasWildcard ? '--dns dns_cf' : '--nginx') + ' \\',
      '  --server letsencrypt',
      '',
      'acme.sh --install-cert -d "' + primary + '" --ecc \\',
      '  --fullchain-file /etc/nginx/ssl/' + primary + '.fullchain.pem \\',
      '  --key-file /etc/nginx/ssl/' + primary + '.key.pem \\',
      '  --reloadcmd "nginx -t && systemctl reload nginx"',
    ].join('\n');

    return {
      targetDomains: targetDomains,
      certManagerYaml: certManagerYaml,
      caddyfile: caddyfile,
      nginxSnippet: nginxSnippet,
    };
  }

  function analyzeFleet(rawInput, options) {
    const opts = options || {};
    const cutoffDate = String(opts.cutoffDate || '2027-03-15');
    const referenceDate = opts.referenceDate ? new Date(opts.referenceDate) : new Date('2026-12-26T12:00:00Z');
    const activeMaxDays = resolveThresholdDays(cutoffDate);
    const chromeEnforced = cutoffDate >= '2027-03-15';

    const parsed = parseUserInput(rawInput);
    const evaluatedCerts = parsed.items.map(function (item, idx) {
      const commonName = String(item.commonName || item.domain || item.name || ('cert-' + (idx + 1))).trim();
      const isCa = Boolean(item.isCa || item.role === 'intermediate-ca' || item.role === 'root-ca');
      const role = item.role || (isCa ? 'intermediate-ca' : 'leaf');

      let validFrom;
      let validTo;
      let lifetimeMs;
      if (item.validFrom && item.validTo) {
        validFrom = new Date(item.validFrom);
        validTo = new Date(item.validTo);
        if (isNaN(validFrom.getTime()) || isNaN(validTo.getTime())) {
          throw new Error('Invalid validFrom/validTo date on "' + commonName + '".');
        }
        lifetimeMs = Math.max(0, validTo.getTime() - validFrom.getTime());
      } else if (typeof item.lifetimeDays === 'number' && isFinite(item.lifetimeDays)) {
        lifetimeMs = Math.round(item.lifetimeDays * MS_PER_DAY);
        validFrom = new Date(referenceDate.getTime() - 10 * MS_PER_DAY);
        validTo = new Date(validFrom.getTime() + lifetimeMs);
      } else {
        throw new Error('Certificate "' + commonName + '" requires validFrom/validTo or lifetimeDays.');
      }

      const lifetimeDays = Math.round((lifetimeMs / MS_PER_DAY) * 100) / 100;
      const isExpired = validTo.getTime() < referenceDate.getTime();
      const sans = Array.isArray(item.sans)
        ? item.sans.map(function (s) { return String(s).trim(); }).filter(Boolean)
        : isCa
          ? []
          : [commonName];
      const hasWildcard = sans.some(function (s) { return s.indexOf('*.') === 0; });
      const keyAlgorithm = String(item.keyAlgorithm || 'ECDSA P-384');
      const curveOid = item.curveOid || (isP256Algo(keyAlgorithm, null) ? OID_P256 : null);
      const isP256Key = isP256Algo(keyAlgorithm, curveOid);
      const issuer = String(item.issuer || 'Unknown CA');
      const issuerKeyAlgorithm = String(item.issuerKeyAlgorithm || item.caKeyAlgorithm || '');
      const issuerIsP256Ca = isP256Algo(issuerKeyAlgorithm, item.caCurveOid);
      const sigAlg = String(item.signatureAlgorithm || 'ecdsa-with-SHA384');
      const autoNorm = String(item.automation || 'manual').trim().toLowerCase();
      const isManualRenewal = isCa ? false : !/acme|cert-?manager|caddy|certbot|lego|aws-acm|cloudflare|auto/i.test(autoNorm);
      const acmeAriEnabled = isCa ? true : Boolean(item.acmeAri || autoNorm === 'acme-ari' || autoNorm === 'caddy');

      const findings = [];
      function push(ruleId, severity, isCliffViolation, message, remediation) {
        findings.push({
          ruleId: ruleId,
          severity: severity,
          isCliffViolation: isCliffViolation,
          certId: String(item.id || ('cert-' + (idx + 1))),
          subject: commonName,
          source: String(item.source || (parsed.mode === 'pem' ? 'pasted.pem' : 'inventory.json')),
          message: message,
          remediation: remediation,
        });
      }

      if (isExpired) {
        push('CC-X509-EXPIRED', 'CRITICAL', true, 'Certificate "' + commonName + '" expired on ' + validTo.toISOString() + '.', 'Re-issue via automated ACME (<=60d, ECDSA P-384).');
      }
      if (/\b(?:sha-?1|md5)\b/i.test(sigAlg)) {
        push('CC-CRYPTO-WEAK-SIG', 'CRITICAL', true, 'Deprecated signature algorithm "' + sigAlg + '" on "' + commonName + '".', 'Upgrade to SHA-256 / SHA-384 signatures.');
      }
      const rsaMatch = /rsa[-_\s]*(\d{3,4})/i.exec(keyAlgorithm);
      const rsaBits = item.keyBits || (rsaMatch ? parseInt(rsaMatch[1], 10) : null);
      if ((rsaMatch && rsaBits && rsaBits < 2048) || /secp256k1/i.test(keyAlgorithm)) {
        push('CC-CRYPTO-WEAK-KEY', 'CRITICAL', true, 'Weak or non-WebPKI key "' + keyAlgorithm + '" on "' + commonName + '".', 'Rotate key to ECDSA P-384 or RSA-3072.');
      }

      if (isCa && isP256Key) {
        push(
          'CC-CHROME164-P256-CA',
          'CRITICAL',
          chromeEnforced,
          'CA "' + commonName + '" uses ECDSA P-256 (OID ' + OID_P256 + '), distrusted by Chrome 164+/Edge on 15/03/2027.',
          'Migrate issuing CA chain to ECDSA P-384 or RSA-3072+ before 2027-03-15.',
        );
      } else if (!isCa && issuerIsP256Ca) {
        push(
          'CC-CHROME164-P256-CA',
          'CRITICAL',
          chromeEnforced,
          'Leaf "' + commonName + '" chains to an ECDSA P-256 CA/Intermediate ("' + issuer + '", OID ' + OID_P256 + '), blocked by Chrome 164+/Edge on 15/03/2027.',
          'Re-issue leaf under an ECDSA P-384 or RSA-3072+ intermediate CA and deploy fullchain.',
        );
      }

      for (let r = 0; r < LEGACY_ROOT_REGEXES.length; r++) {
        if (LEGACY_ROOT_REGEXES[r].re.test(issuer + ' ' + (isCa ? commonName : ''))) {
          push(
            'CC-CHROME-LEGACY-ROOT',
            'CRITICAL',
            true,
            'Certificate "' + commonName + '" references ' + LEGACY_ROOT_REGEXES[r].label + ' ("' + issuer + '").',
            'Migrate to a modern Chrome Root Program compliant ACME CA.',
          );
          break;
        }
      }

      if (!isCa) {
        if (lifetimeMs > 200 * MS_PER_DAY) {
          push(
            'CC-SC081-200D',
            'CRITICAL',
            true,
            'Lifetime (' + lifetimeDays + 'd) breaches current 200-day and 15/03/2027 100-day SC-081v3 caps.',
            'Shorten duration to 60 days (1440h) with automated ACME ARI renewal.',
          );
        } else if (lifetimeMs > 100 * MS_PER_DAY) {
          const cliffNow = activeMaxDays <= 100;
          push(
            'CC-SC081-100D',
            cliffNow ? 'HIGH' : 'MEDIUM',
            cliffNow,
            'Lifetime (' + lifetimeDays + 'd) breaches the 100-day 15/03/2027 SC-081v3 cliff (active max: ' + activeMaxDays + 'd).',
            'Configure 60-day ACME issuance before 15/03/2027.',
          );
        } else if (lifetimeMs > 47 * MS_PER_DAY) {
          const cliff47 = activeMaxDays <= 47;
          push(
            'CC-SC081-47D',
            cliff47 ? 'HIGH' : 'INFO',
            cliff47,
            cliff47
              ? 'Lifetime (' + lifetimeDays + 'd) breaches the 47-day 15/03/2029 SC-081v3 cliff.'
              : 'Compliant for 15/03/2027 (' + lifetimeDays + 'd <= 100d); plan 30-day ACME ARI before 15/03/2029 (47d).',
            'Target <=45-day / 30-day ACME ARI cadence ahead of 2029.',
          );
        }

        if (sans.length === 0) {
          push('CC-X509-MISSING-SAN', 'CRITICAL', true, 'Leaf "' + commonName + '" has no SAN extension.', 'Include explicit DNS/IP SANs.');
        }
        if (hasWildcard) {
          push('CC-X509-WILDCARD-DNS01', 'MEDIUM', false, 'Wildcard SAN on "' + commonName + '" requires automated DNS-01 ACME rotation.', 'Configure scoped DNS-01 credentials or split into per-service HTTP-01 certs.');
        }
        if (isManualRenewal) {
          push('CC-OPS-MANUAL-RENEWAL', 'HIGH', false, 'Manual renewal detected on "' + commonName + '" — severe outage risk at 100d/47d cadence.', 'Automate renewal with cert-manager, Caddy, or acme.sh + ARI.');
        } else if (!acmeAriEnabled) {
          push('CC-OPS-NO-ACME-ARI', 'INFO', false, 'Automated cert "' + commonName + '" does not advertise ACME ARI (RFC 9773).', 'Enable ACME ARI in cert-manager >=1.16 or Caddy >=2.8.');
        }
      }

      const hasCliff = findings.some(function (f) { return f.isCliffViolation; });
      const hasWarn = findings.some(function (f) { return f.severity === 'HIGH' || f.severity === 'MEDIUM'; });
      const status = hasCliff ? 'CLIFF_VIOLATION' : hasWarn ? 'WARN' : 'PASS';

      return {
        id: String(item.id || ('cert-' + (idx + 1))),
        commonName: commonName,
        role: role,
        isCa: isCa,
        issuer: issuer,
        issuerKeyAlgorithm: issuerKeyAlgorithm || null,
        issuerIsP256Ca: issuerIsP256Ca,
        sans: sans,
        hasWildcard: hasWildcard,
        validFrom: validFrom.toISOString(),
        validTo: validTo.toISOString(),
        lifetimeDays: lifetimeDays,
        keyAlgorithm: keyAlgorithm,
        isP256Key: isP256Key,
        automation: isCa ? 'ca-managed' : autoNorm || 'manual',
        isManualRenewal: isManualRenewal,
        acmeAriEnabled: acmeAriEnabled,
        status: status,
        findings: findings,
      };
    });

    const allFindings = [];
    for (let i = 0; i < evaluatedCerts.length; i++) {
      for (let j = 0; j < evaluatedCerts[i].findings.length; j++) {
        allFindings.push(evaluatedCerts[i].findings[j]);
      }
    }

    let penalty = 0;
    for (let i = 0; i < allFindings.length; i++) {
      const sev = allFindings[i].severity;
      if (sev === 'CRITICAL') penalty += 30;
      else if (sev === 'HIGH') penalty += 15;
      else if (sev === 'MEDIUM') penalty += 8;
      else if (sev === 'LOW') penalty += 2;
    }
    const scaled = evaluatedCerts.length > 4 ? Math.round((penalty * 4) / evaluatedCerts.length) : penalty;
    let score = Math.max(0, 100 - scaled);
    if (allFindings.some(function (f) { return f.severity === 'CRITICAL'; })) score = Math.min(score, 65);
    else if (allFindings.some(function (f) { return f.isCliffViolation; })) score = Math.min(score, 78);

    const cliffCount = evaluatedCerts.filter(function (c) { return c.status === 'CLIFF_VIOLATION'; }).length;
    const warnCount = evaluatedCerts.filter(function (c) { return c.status === 'WARN'; }).length;
    const p256Count = evaluatedCerts.filter(function (c) {
      return c.findings.some(function (f) { return f.ruleId === 'CC-CHROME164-P256-CA'; });
    }).length;
    const manualCount = evaluatedCerts.filter(function (c) { return c.isManualRenewal; }).length;
    const overallStatus = cliffCount > 0 ? 'CLIFF_VIOLATION' : warnCount > 0 ? 'WARN' : 'PASS';
    const workload = calculateBigIntWorkload(evaluatedCerts, opts.workload);
    const remediation = generateRemediationSnippets(evaluatedCerts, activeMaxDays);

    return {
      schemaVersion: '1.0.0',
      tool: 'certcliff-2027-workbench',
      toolVersion: WORKBENCH_VERSION,
      generatedAt: new Date().toISOString(),
      cutoffDate: cutoffDate,
      activeMaxDays: activeMaxDays,
      inputMode: parsed.mode,
      status: overallStatus,
      exitCode: cliffCount > 0 ? 2 : 0,
      score: score,
      summary: {
        totalCertificates: evaluatedCerts.length,
        cliffViolationCount: cliffCount,
        warnCount: warnCount,
        passCount: evaluatedCerts.length - cliffCount - warnCount,
        p256CaViolations: p256Count,
        manualRenewalCount: manualCount,
        totalFindings: allFindings.length,
      },
      workload: workload,
      certificates: evaluatedCerts,
      findings: allFindings,
      remediation: remediation,
    };
  }

  // ========================================================================
  // XSS-Safe Printable Boardroom HTML & SARIF 2.1.0 Exporters
  // ========================================================================

  function escapeHtml(value) {
    return String(value == null ? '' : value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function buildSarifExport(result) {
    const ruleIds = [];
    const seen = {};
    for (let i = 0; i < result.findings.length; i++) {
      const id = result.findings[i].ruleId;
      if (!seen[id]) {
        seen[id] = true;
        ruleIds.push(id);
      }
    }
    return {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'CertCliff 2027',
              version: WORKBENCH_VERSION,
              informationUri: 'https://ngrey9.github.io/certcliff-2027/',
              rules: ruleIds.map(function (id) {
                return { id: id, shortDescription: { text: id } };
              }),
            },
          },
          results: result.findings.map(function (f) {
            return {
              ruleId: f.ruleId,
              level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : f.severity === 'MEDIUM' ? 'warning' : 'note',
              message: { text: f.message + ' Remediation: ' + f.remediation },
              locations: [{ physicalLocation: { artifactLocation: { uri: f.source }, region: { startLine: 1 } } }],
              properties: { severity: f.severity, subject: f.subject, isCliffViolation: f.isCliffViolation },
            };
          }),
        },
      ],
    };
  }

  function buildPrintableHtmlReport(result) {
    const rows = result.certificates
      .map(function (c) {
        const caRisk = c.isP256Key && c.isCa
          ? 'ECDSA P-256 CA (DISTRUSTED 15/03/2027)'
          : c.issuerIsP256Ca
            ? 'Chains to P-256 CA (DISTRUSTED)'
            : c.issuer;
        return (
          '<tr>' +
          '<td><code>' + escapeHtml(c.commonName) + '</code></td>' +
          '<td>' + escapeHtml(c.role) + '</td>' +
          '<td>' + escapeHtml(String(c.lifetimeDays) + 'd') + '</td>' +
          '<td>' + escapeHtml(c.keyAlgorithm) + '</td>' +
          '<td>' + escapeHtml(caRisk) + '</td>' +
          '<td>' + escapeHtml(c.automation) + '</td>' +
          '<td><strong>' + escapeHtml(c.status) + '</strong></td>' +
          '</tr>'
        );
      })
      .join('');

    const findingItems =
      result.findings.length === 0
        ? '<p>No SC-081v3 or Chrome 164+ policy violations detected.</p>'
        : '<ul>' +
          result.findings
            .map(function (f) {
              return (
                '<li><strong>[' +
                escapeHtml(f.severity) +
                '] ' +
                escapeHtml(f.ruleId) +
                '</strong> (<code>' +
                escapeHtml(f.subject) +
                '</code>): ' +
                escapeHtml(f.message) +
                ' <em>Fix: ' +
                escapeHtml(f.remediation) +
                '</em></li>'
              );
            })
            .join('') +
          '</ul>';

    return [
      '<!DOCTYPE html>',
      '<html lang="en">',
      '<head>',
      '<meta charset="UTF-8">',
      '<meta name="viewport" content="width=device-width, initial-scale=1.0">',
      '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src \'none\'; style-src \'unsafe-inline\'; img-src \'self\' data:; base-uri \'none\'; form-action \'none\'; object-src \'none\';">',
      '<title>CertCliff 2027 — Boardroom TLS Readiness Report</title>',
      '<style>',
      'body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;color:#0f172a;background:#fff;margin:2rem auto;max-width:980px;padding:0 1.25rem;line-height:1.55}',
      'h1{font-size:1.75rem;margin-bottom:0.25rem} h2{font-size:1.15rem;margin-top:1.75rem;border-bottom:1px solid #cbd5e1;padding-bottom:0.35rem}',
      '.meta{color:#475569;font-size:0.9rem;margin-bottom:1.25rem}',
      '.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:0.75rem;margin:1rem 0}',
      '.kpi{border:1px solid #cbd5e1;border-radius:8px;padding:0.75rem}',
      '.kpi span{display:block;font-size:0.75rem;color:#64748b} .kpi strong{font-size:1.2rem}',
      'table{width:100%;border-collapse:collapse;font-size:0.85rem;margin-top:0.75rem}',
      'th,td{border:1px solid #cbd5e1;padding:0.5rem 0.6rem;text-align:left;vertical-align:top}',
      'th{background:#f1f5f9}',
      'pre{background:#f8fafc;border:1px solid #cbd5e1;padding:0.9rem;border-radius:6px;overflow-x:auto;font-size:0.8rem}',
      'code{font-family:ui-monospace,Consolas,monospace;font-size:0.85em}',
      '@media print{body{margin:0.5rem}}',
      '</style>',
      '</head>',
      '<body>',
      '<h1>CertCliff 2027 — Boardroom TLS Readiness Report</h1>',
      '<div class="meta">Cutoff: ' +
        escapeHtml(result.cutoffDate) +
        ' (Max ' +
        escapeHtml(String(result.activeMaxDays)) +
        'd) &middot; Verdict: <strong>' +
        escapeHtml(result.status) +
        '</strong> &middot; Generated: ' +
        escapeHtml(result.generatedAt) +
        '</div>',
      '<div class="kpis">',
      '<div class="kpi"><span>Readiness Score</span><strong>' + escapeHtml(String(result.score)) + ' / 100</strong></div>',
      '<div class="kpi"><span>Cliff Violations</span><strong>' + escapeHtml(String(result.summary.cliffViolationCount)) + '</strong></div>',
      '<div class="kpi"><span>P-256 CA Hits</span><strong>' + escapeHtml(String(result.summary.p256CaViolations)) + '</strong></div>',
      '<div class="kpi"><span>2027 Outage Exposure</span><strong>' + escapeHtml(result.workload.outageExposureUsd2027) + '</strong></div>',
      '</div>',
      '<h2>Certificate Fleet Matrix</h2>',
      '<table><thead><tr><th>Certificate</th><th>Role</th><th>Lifetime</th><th>Key</th><th>Issuer / CA Risk</th><th>Automation</th><th>Status</th></tr></thead><tbody>' +
        rows +
        '</tbody></table>',
      '<h2>Audit Findings (' + escapeHtml(String(result.findings.length)) + ')</h2>',
      findingItems,
      '<h2>Auto-Remediation Plan (Kubernetes cert-manager YAML)</h2>',
      '<pre><code>' + escapeHtml(result.remediation.certManagerYaml) + '</code></pre>',
      '</body></html>',
    ].join('\n');
  }

  // ========================================================================
  // DOM Rendering Helpers (pure createElement + textContent only)
  // ========================================================================

  function clearElement(el) {
    while (el && el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function createEl(doc, tag, className, text) {
    const el = doc.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function triggerDownload(doc, filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = doc.createElement('a');
    a.href = url;
    a.download = filename;
    doc.body.appendChild(a);
    a.click();
    doc.body.removeChild(a);
    setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 1500);
  }

  function formatCountdown(targetIso, nowDate) {
    const diffMs = new Date(targetIso).getTime() - nowDate.getTime();
    if (diffMs <= 0) return 'ENFORCED NOW (15/03/2027)';
    const days = Math.floor(diffMs / MS_PER_DAY);
    const hours = Math.floor((diffMs % MS_PER_DAY) / 3600000);
    return days + 'd ' + hours + 'h remaining';
  }

  function initSite(doc) {
    // Mobile nav toggle on all pages (index + legal pages)
    const navToggle = doc.getElementById('nav-toggle');
    const primaryNav = doc.getElementById('primary-nav');
    if (navToggle && primaryNav) {
      navToggle.addEventListener('click', function () {
        const expanded = navToggle.getAttribute('aria-expanded') === 'true';
        navToggle.setAttribute('aria-expanded', expanded ? 'false' : 'true');
        primaryNav.classList.toggle('is-open', !expanded);
      });
    }

    const countdownEl = doc.getElementById('cliff-countdown');
    if (countdownEl) {
      countdownEl.textContent = formatCountdown(CLIFF_DATE_UTC, new Date());
    }

    const inputEl = doc.getElementById('wb-input');
    if (!inputEl) return;

    const cutoffEl = doc.getElementById('wb-cutoff');
    const errorEl = doc.getElementById('wb-error');
    const scoreValEl = doc.getElementById('wb-score-value');
    const scoreMeterEl = doc.getElementById('wb-score-meter');
    const verdictPillEl = doc.getElementById('wb-verdict-pill');
    const kpiTotalEl = doc.getElementById('kpi-total');
    const kpiViolationsEl = doc.getElementById('kpi-violations');
    const kpiP256El = doc.getElementById('kpi-p256');
    const certTbodyEl = doc.getElementById('wb-cert-tbody');
    const findingsListEl = doc.getElementById('wb-findings-list');
    const remediationCodeEl = doc.getElementById('wb-remediation-code');
    const copyFeedbackEl = doc.getElementById('wb-copy-feedback');

    const outageCostEl = doc.getElementById('calc-outage-cost');
    const engRateEl = doc.getElementById('calc-eng-rate');
    const manualMinsEl = doc.getElementById('calc-manual-mins');
    const outageHoursEl = doc.getElementById('calc-outage-hours');

    const calcRenewalsEl = doc.getElementById('calc-renewals-2027');
    const calcRenewals2029El = doc.getElementById('calc-renewals-2029');
    const calcLaborEl = doc.getElementById('calc-labor-2027');
    const calcExposureEl = doc.getElementById('calc-exposure-2027');
    const calcSavingsEl = doc.getElementById('calc-savings-2027');
    const calcHoursEl = doc.getElementById('calc-manual-hours');

    let activeRemediationTab = 'cert-manager';
    let lastReport = null;

    function getWorkloadInputs() {
      return {
        outageCostPerHourUsd: Number(outageCostEl ? outageCostEl.value : 15000) || 15000,
        engineerHourlyRateUsd: Number(engRateEl ? engRateEl.value : 120) || 120,
        manualMinutesPerRenewal: Number(manualMinsEl ? manualMinsEl.value : 45) || 45,
        avgOutageHoursPerIncident: Number(outageHoursEl ? outageHoursEl.value : 3) || 3,
      };
    }

    function renderRemediationSnippet() {
      if (!lastReport || !remediationCodeEl) return;
      if (activeRemediationTab === 'caddy') {
        remediationCodeEl.textContent = lastReport.remediation.caddyfile;
      } else if (activeRemediationTab === 'nginx') {
        remediationCodeEl.textContent = lastReport.remediation.nginxSnippet;
      } else {
        remediationCodeEl.textContent = lastReport.remediation.certManagerYaml;
      }
    }

    function renderReport(report) {
      lastReport = report;
      if (errorEl) {
        errorEl.textContent = '';
        errorEl.classList.add('is-hidden');
      }

      const stateClass = report.status === 'PASS' ? 'is-pass' : report.status === 'WARN' ? 'is-warn' : 'is-fail';
      if (scoreValEl) {
        scoreValEl.textContent = String(report.score);
        scoreValEl.className = 'score-big tabular ' + stateClass;
      }
      if (scoreMeterEl) {
        scoreMeterEl.value = report.score;
        scoreMeterEl.className = 'score-meter ' + stateClass;
      }
      if (verdictPillEl) {
        verdictPillEl.textContent =
          report.status === 'PASS'
            ? 'PASS · SC-081v3 & Chrome 164+ Ready'
            : report.status === 'WARN'
              ? 'WARN · Hardening Needed'
              : 'CLIFF VIOLATION · Exit Code 2';
        verdictPillEl.className =
          'pill ' + (report.status === 'PASS' ? 'pill-emerald' : report.status === 'WARN' ? 'pill-amber' : 'pill-rose');
      }

      if (kpiTotalEl) kpiTotalEl.textContent = String(report.summary.totalCertificates);
      if (kpiViolationsEl) kpiViolationsEl.textContent = String(report.summary.cliffViolationCount);
      if (kpiP256El) kpiP256El.textContent = String(report.summary.p256CaViolations);

      if (certTbodyEl) {
        clearElement(certTbodyEl);
        for (let i = 0; i < report.certificates.length; i++) {
          const c = report.certificates[i];
          const tr = doc.createElement('tr');

          const tdName = doc.createElement('td');
          tdName.appendChild(createEl(doc, 'code', '', c.commonName));
          tr.appendChild(tdName);

          tr.appendChild(createEl(doc, 'td', 'tabular', c.lifetimeDays + 'd'));
          tr.appendChild(createEl(doc, 'td', '', c.keyAlgorithm));

          const caRiskText = c.isP256Key && c.isCa
            ? 'P-256 CA (DISTRUSTED)'
            : c.issuerIsP256Ca
              ? 'Chains to P-256 CA'
              : c.issuer;
          tr.appendChild(createEl(doc, 'td', '', caRiskText));
          tr.appendChild(createEl(doc, 'td', '', c.automation));

          const tdStatus = doc.createElement('td');
          const pillCls = c.status === 'PASS' ? 'pill pill-emerald' : c.status === 'WARN' ? 'pill pill-amber' : 'pill pill-rose';
          tdStatus.appendChild(createEl(doc, 'span', pillCls, c.status));
          tr.appendChild(tdStatus);

          certTbodyEl.appendChild(tr);
        }
      }

      if (findingsListEl) {
        clearElement(findingsListEl);
        if (report.findings.length === 0) {
          const emptyLi = createEl(doc, 'li', 'finding-card sev-info');
          emptyLi.appendChild(createEl(doc, 'p', 'finding-msg', 'Zero SC-081v3 or Chrome 164+ findings detected. Fleet is ready for 15/03/2027.'));
          findingsListEl.appendChild(emptyLi);
        } else {
          for (let j = 0; j < report.findings.length; j++) {
            const f = report.findings[j];
            const sevLower = f.severity.toLowerCase();
            const li = createEl(doc, 'li', 'finding-card sev-' + sevLower);
            const head = createEl(doc, 'div', 'finding-head');
            const badgeCls =
              f.severity === 'CRITICAL'
                ? 'pill pill-rose'
                : f.severity === 'HIGH'
                  ? 'pill pill-amber'
                  : f.severity === 'MEDIUM'
                    ? 'pill pill-blue'
                    : 'pill pill-muted';
            head.appendChild(createEl(doc, 'span', badgeCls, f.severity));
            head.appendChild(createEl(doc, 'code', '', f.ruleId));
            head.appendChild(createEl(doc, 'span', 'mono', f.subject));
            li.appendChild(head);
            li.appendChild(createEl(doc, 'p', 'finding-msg', f.message));
            li.appendChild(createEl(doc, 'p', 'finding-fix', 'Auto-Fix: ' + f.remediation));
            findingsListEl.appendChild(li);
          }
        }
      }

      if (calcRenewalsEl) calcRenewalsEl.textContent = report.workload.renewals2027.toString() + ' / yr';
      if (calcRenewals2029El) calcRenewals2029El.textContent = report.workload.renewals2029.toString() + ' / yr';
      if (calcHoursEl) calcHoursEl.textContent = report.workload.manualHours2027.toString() + ' hrs / yr';
      if (calcLaborEl) calcLaborEl.textContent = report.workload.laborUsd2027;
      if (calcExposureEl) calcExposureEl.textContent = report.workload.outageExposureUsd2027;
      if (calcSavingsEl) calcSavingsEl.textContent = report.workload.annualSavingsUsd;

      renderRemediationSnippet();
    }

    function runAnalysis() {
      try {
        const result = analyzeFleet(inputEl.value, {
          cutoffDate: cutoffEl ? cutoffEl.value : '2027-03-15',
          workload: getWorkloadInputs(),
        });
        renderReport(result);
      } catch (err) {
        if (errorEl) {
          errorEl.textContent = err && err.message ? err.message : String(err);
          errorEl.classList.remove('is-hidden');
        }
      }
    }

    const presetButtons = doc.querySelectorAll('[data-preset]');
    function loadPreset(presetKey) {
      const preset = PRESETS[presetKey];
      if (!preset) return;
      inputEl.value = JSON.stringify(preset.data, null, 2);
      for (let i = 0; i < presetButtons.length; i++) {
        presetButtons[i].classList.toggle('is-active', presetButtons[i].getAttribute('data-preset') === presetKey);
      }
      runAnalysis();
    }

    for (let i = 0; i < presetButtons.length; i++) {
      presetButtons[i].addEventListener('click', function () {
        loadPreset(this.getAttribute('data-preset'));
      });
    }

    const analyzeBtn = doc.getElementById('wb-analyze-btn');
    if (analyzeBtn) analyzeBtn.addEventListener('click', runAnalysis);
    if (cutoffEl) cutoffEl.addEventListener('change', runAnalysis);

    const calcFieldList = [outageCostEl, engRateEl, manualMinsEl, outageHoursEl];
    for (let c = 0; c < calcFieldList.length; c++) {
      if (calcFieldList[c]) calcFieldList[c].addEventListener('input', runAnalysis);
    }

    const tabButtons = doc.querySelectorAll('[data-rem-tab]');
    for (let t = 0; t < tabButtons.length; t++) {
      tabButtons[t].addEventListener('click', function () {
        activeRemediationTab = this.getAttribute('data-rem-tab') || 'cert-manager';
        for (let k = 0; k < tabButtons.length; k++) {
          tabButtons[k].classList.toggle('is-active', tabButtons[k] === this);
        }
        renderRemediationSnippet();
      });
    }

    const copyBtn = doc.getElementById('wb-copy-remediation');
    if (copyBtn) {
      copyBtn.addEventListener('click', function () {
        if (!remediationCodeEl) return;
        const text = remediationCodeEl.textContent || '';
        if (typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).catch(function () {});
        }
        if (copyFeedbackEl) {
          copyFeedbackEl.textContent = 'Copied ' + activeRemediationTab + ' config!';
          setTimeout(function () {
            copyFeedbackEl.textContent = '';
          }, 2200);
        }
      });
    }

    const exportJsonBtn = doc.getElementById('wb-export-json');
    if (exportJsonBtn) {
      exportJsonBtn.addEventListener('click', function () {
        if (!lastReport) return;
        const safeJson = JSON.stringify(
          lastReport,
          function (_k, v) { return typeof v === 'bigint' ? v.toString() : v; },
          2,
        );
        triggerDownload(doc, 'certcliff-2027-readiness-report.json', safeJson, 'application/json;charset=utf-8');
      });
    }

    const exportSarifBtn = doc.getElementById('wb-export-sarif');
    if (exportSarifBtn) {
      exportSarifBtn.addEventListener('click', function () {
        if (!lastReport) return;
        const sarif = buildSarifExport(lastReport);
        triggerDownload(doc, 'certcliff-2027.sarif.json', JSON.stringify(sarif, null, 2), 'application/sarif+json;charset=utf-8');
      });
    }

    const exportHtmlBtn = doc.getElementById('wb-export-html');
    if (exportHtmlBtn) {
      exportHtmlBtn.addEventListener('click', function () {
        if (!lastReport) return;
        const html = buildPrintableHtmlReport(lastReport);
        triggerDownload(doc, 'certcliff-2027-boardroom-report.html', html, 'text/html;charset=utf-8');
      });
    }

    // Load default preset (Legacy 398-Day Enterprise Fleet) immediately
    loadPreset('legacy398');
  }

  return {
    WORKBENCH_VERSION: WORKBENCH_VERSION,
    PRESETS: PRESETS,
    parsePemInput: parsePemInput,
    parseUserInput: parseUserInput,
    analyzeFleet: analyzeFleet,
    calculateBigIntWorkload: calculateBigIntWorkload,
    buildSarifExport: buildSarifExport,
    buildPrintableHtmlReport: buildPrintableHtmlReport,
    escapeHtml: escapeHtml,
    formatCentsUsd: formatCentsUsd,
    initSite: initSite,
  };
});
