#!/usr/bin/env node
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  CERTCLIFF_VERSION,
  DEFAULT_CUTOFF_DATE,
  analyzeInventoryEntries,
  analyzePemCertificates,
  buildAuditReport,
  generateAutoRemediation,
  parseInventoryJson,
  parseIsoDateStrict,
  toMarkdownSummary,
  toSarifReport,
  type InventoryCertInput,
} from './core/cert-analyzer.ts';

const PROTOCOL_VERSION = '2025-11-25';

interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export const MCP_TOOLS = [
  {
    name: 'certcliff_audit_pem',
    description:
      'Audit an X.509 PEM certificate or fullchain PEM bundle offline against the 15/03/2027 dual TLS cliff: CA/B Forum Ballot SC-081v3 (200d -> 100d -> 47d lifetime limits) and Chrome 164+/Edge ECDSA P-256 (OID 1.2.840.10045.3.1.7) & legacy Root CA distrust.',
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['pem'],
      properties: {
        pem: {
          type: 'string',
          description: 'PEM-encoded X.509 certificate or fullchain PEM bundle (-----BEGIN CERTIFICATE----- ...).',
        },
        cutoffDate: {
          type: 'string',
          description: 'Policy enforcement cutoff date in YYYY-MM-DD (default: 2027-03-15).',
          default: DEFAULT_CUTOFF_DATE,
        },
        referenceDate: {
          type: 'string',
          description: 'Optional ISO-8601 UTC evaluation timestamp for deterministic expiration checks.',
        },
        sourceName: {
          type: 'string',
          description: 'Logical certificate file/service identifier (default: inline.pem).',
        },
        automation: {
          type: 'string',
          description: 'Renewal automation mechanism (manual, cert-manager, acme-ari, caddy, certbot, aws-acm).',
        },
        acmeAri: {
          type: 'boolean',
          description: 'Whether ACME Renewal Information (RFC 9773 ARI) is enabled.',
        },
      },
    },
  },
  {
    name: 'certcliff_check_inventory',
    description:
      'Evaluate a JSON certificate inventory fleet against CA/B Forum SC-081v3 (100-day / 47-day) and Chrome 164+ P-256 CA distrust, compute BigInt annual renewal workload & outage risk exposure, and output JSON, SARIF 2.1.0, or Markdown summary.',
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['inventory'],
      properties: {
        inventory: {
          description: 'Array of certificate inventory records, an object { certificates: [...] }, or a JSON string.',
          oneOf: [
            { type: 'array', items: { type: 'object' } },
            { type: 'object' },
            { type: 'string' },
          ],
        },
        cutoffDate: {
          type: 'string',
          description: 'Policy enforcement cutoff date in YYYY-MM-DD (default: 2027-03-15).',
          default: DEFAULT_CUTOFF_DATE,
        },
        referenceDate: {
          type: 'string',
          description: 'Optional ISO-8601 UTC evaluation timestamp.',
        },
        format: {
          type: 'string',
          enum: ['json', 'sarif', 'md'],
          description: 'Output report representation (default: json).',
          default: 'json',
        },
        outageCostPerHourUsd: {
          type: 'number',
          description: 'Estimated hourly outage revenue/SLA impact in USD (default: 15000).',
        },
        engineerHourlyRateUsd: {
          type: 'number',
          description: 'Fully loaded SRE/DevOps hourly cost in USD (default: 120).',
        },
        manualMinutesPerRenewal: {
          type: 'number',
          description: 'Engineering minutes per manual certificate renewal (default: 45).',
        },
      },
    },
  },
  {
    name: 'certcliff_generate_acme_plan',
    description:
      'Generate ready-to-apply SC-081v3 (<=60-day / <=47-day) and Chrome 164+ P-384/RSA-3072 auto-remediation configs for Kubernetes cert-manager YAML, Caddyfile, and Nginx + acme.sh with ACME ARI (RFC 9773).',
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['domains'],
      properties: {
        domains: {
          type: 'array',
          items: { type: 'string' },
          minItems: 1,
          description: 'List of hostnames or wildcard domains to remediate (e.g. ["api.example.com", "*.edge.example.com"]).',
        },
        target: {
          type: 'string',
          enum: ['cert-manager', 'caddy', 'nginx', 'all'],
          description: 'Infrastructure target snippet to return (default: all).',
          default: 'all',
        },
        keyAlgorithm: {
          type: 'string',
          enum: ['ecdsa-p384', 'rsa-3072'],
          description: 'Post-2027 Chrome 164+ compliant private key algorithm (default: ecdsa-p384).',
          default: 'ecdsa-p384',
        },
        durationDays: {
          type: 'number',
          minimum: 14,
          maximum: 90,
          description: 'Target certificate validity duration in days (default: 60; use <=45 for 2029 47-day readiness).',
          default: 60,
        },
        email: {
          type: 'string',
          description: 'ACME registration contact email.',
          default: 'sre-tls@example.com',
        },
        namespace: {
          type: 'string',
          description: 'Kubernetes namespace for cert-manager Certificate manifest.',
          default: 'production',
        },
        enableAri: {
          type: 'boolean',
          description: 'Include ACME Renewal Information (RFC 9773) annotations/configuration (default: true).',
          default: true,
        },
      },
    },
  },
] as const;

function executeTool(name: string, args: Record<string, unknown>): {
  content: Array<{ type: 'text'; text: string }>;
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
} {
  try {
    if (name === 'certcliff_audit_pem') {
      const pem = typeof args.pem === 'string' ? args.pem : '';
      if (!pem.trim()) {
        return {
          isError: true,
          content: [{ type: 'text', text: 'Invalid arguments: "pem" must be a non-empty PEM string.' }],
        };
      }
      const cutoffDate = typeof args.cutoffDate === 'string' ? args.cutoffDate : DEFAULT_CUTOFF_DATE;
      parseIsoDateStrict(cutoffDate, 'cutoffDate');
      const referenceDate = typeof args.referenceDate === 'string' ? args.referenceDate : undefined;
      if (referenceDate) parseIsoDateStrict(referenceDate, 'referenceDate');

      const certs = analyzePemCertificates(pem, {
        cutoffDate,
        referenceDate,
        sourceName: typeof args.sourceName === 'string' ? args.sourceName : 'inline.pem',
        automation: typeof args.automation === 'string' ? args.automation : 'manual',
        acmeAri: typeof args.acmeAri === 'boolean' ? args.acmeAri : false,
      });
      const report = buildAuditReport(certs, { cutoffDate, referenceDate });

      return {
        content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
        structuredContent: report as unknown as Record<string, unknown>,
      };
    }

    if (name === 'certcliff_check_inventory') {
      const rawInventory = args.inventory;
      let entries: InventoryCertInput[];
      if (typeof rawInventory === 'string') {
        entries = parseInventoryJson(rawInventory, 'mcp-inventory.json');
      } else if (Array.isArray(rawInventory)) {
        entries = rawInventory as InventoryCertInput[];
      } else if (rawInventory && typeof rawInventory === 'object') {
        entries = parseInventoryJson(JSON.stringify(rawInventory), 'mcp-inventory.json');
      } else {
        return {
          isError: true,
          content: [{ type: 'text', text: 'Invalid arguments: "inventory" must be an array, object, or JSON string.' }],
        };
      }

      if (entries.length === 0) {
        return {
          isError: true,
          content: [{ type: 'text', text: 'Invalid arguments: "inventory" must contain at least one certificate record.' }],
        };
      }

      const cutoffDate = typeof args.cutoffDate === 'string' ? args.cutoffDate : DEFAULT_CUTOFF_DATE;
      parseIsoDateStrict(cutoffDate, 'cutoffDate');
      const referenceDate = typeof args.referenceDate === 'string' ? args.referenceDate : undefined;
      if (referenceDate) parseIsoDateStrict(referenceDate, 'referenceDate');
      const format = typeof args.format === 'string' ? args.format : 'json';

      const workload = {
        outageCostPerHourUsd: typeof args.outageCostPerHourUsd === 'number' ? args.outageCostPerHourUsd : undefined,
        engineerHourlyRateUsd: typeof args.engineerHourlyRateUsd === 'number' ? args.engineerHourlyRateUsd : undefined,
        manualMinutesPerRenewal: typeof args.manualMinutesPerRenewal === 'number' ? args.manualMinutesPerRenewal : undefined,
      };

      const certs = analyzeInventoryEntries(entries, {
        cutoffDate,
        referenceDate,
        sourceName: 'mcp-inventory.json',
      });
      const report = buildAuditReport(certs, { cutoffDate, referenceDate, workload });

      if (format === 'sarif') {
        const sarif = toSarifReport(report);
        return {
          content: [{ type: 'text', text: JSON.stringify(sarif, null, 2) }],
          structuredContent: sarif,
        };
      }
      if (format === 'md') {
        const md = toMarkdownSummary(report);
        return {
          content: [{ type: 'text', text: md }],
          structuredContent: {
            status: report.status,
            exitCode: report.exitCode,
            score: report.score,
            markdown: md,
          },
        };
      }

      return {
        content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
        structuredContent: report as unknown as Record<string, unknown>,
      };
    }

    if (name === 'certcliff_generate_acme_plan') {
      const domains = Array.isArray(args.domains)
        ? args.domains.filter((d): d is string => typeof d === 'string' && d.trim().length > 0)
        : [];
      if (domains.length === 0) {
        return {
          isError: true,
          content: [{ type: 'text', text: 'Invalid arguments: "domains" must be a non-empty array of strings.' }],
        };
      }

      const target =
        args.target === 'cert-manager' || args.target === 'caddy' || args.target === 'nginx' || args.target === 'all'
          ? args.target
          : 'all';
      const keyAlgorithm = args.keyAlgorithm === 'rsa-3072' ? 'rsa-3072' : 'ecdsa-p384';
      const durationDays = typeof args.durationDays === 'number' ? args.durationDays : 60;
      const email = typeof args.email === 'string' ? args.email : 'sre-tls@example.com';
      const namespace = typeof args.namespace === 'string' ? args.namespace : 'production';
      const enableAri = typeof args.enableAri === 'boolean' ? args.enableAri : true;

      const plan = generateAutoRemediation(domains, {
        target,
        keyAlgorithm,
        durationDays,
        email,
        namespace,
        enableAri,
      });

      const payload: Record<string, unknown> =
        target === 'cert-manager'
          ? { target, certManagerYaml: plan.certManagerYaml, migrationChecklist: plan.migrationChecklist }
          : target === 'caddy'
            ? { target, caddyfile: plan.caddyfile, migrationChecklist: plan.migrationChecklist }
            : target === 'nginx'
              ? { target, nginxAcmeSnippet: plan.nginxAcmeSnippet, migrationChecklist: plan.migrationChecklist }
              : (plan as unknown as Record<string, unknown>);

      return {
        content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
        structuredContent: payload,
      };
    }

    return {
      isError: true,
      content: [{ type: 'text', text: `Unknown tool: ${name}` }],
    };
  } catch (err) {
    return {
      isError: true,
      content: [{ type: 'text', text: `Tool execution failed: ${err instanceof Error ? err.message : String(err)}` }],
    };
  }
}

export function handleJsonRpcMessage(message: unknown): JsonRpcResponse | null {
  if (!message || typeof message !== 'object') {
    return {
      jsonrpc: '2.0',
      id: null,
      error: { code: -32600, message: 'Invalid Request: expected JSON-RPC 2.0 object' },
    };
  }

  const req = message as JsonRpcRequest;
  const hasId = Object.prototype.hasOwnProperty.call(req, 'id') && req.id !== undefined;
  const id = hasId ? (req.id ?? null) : null;

  if (req.jsonrpc !== '2.0' || typeof req.method !== 'string') {
    return {
      jsonrpc: '2.0',
      id,
      error: { code: -32600, message: 'Invalid Request: missing jsonrpc="2.0" or method' },
    };
  }

  // Notifications have no id and require no response
  if (!hasId) {
    return null;
  }

  if (req.method === 'initialize') {
    const clientVersion =
      req.params && typeof req.params.protocolVersion === 'string'
        ? req.params.protocolVersion
        : PROTOCOL_VERSION;
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: clientVersion || PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: {
          name: 'certcliff-2027-mcp',
          version: CERTCLIFF_VERSION,
        },
      },
    };
  }

  if (req.method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (req.method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        tools: MCP_TOOLS,
      },
    };
  }

  if (req.method === 'tools/call') {
    const params = req.params ?? {};
    const toolName = typeof params.name === 'string' ? params.name : '';
    const toolArgs =
      params.arguments && typeof params.arguments === 'object' && !Array.isArray(params.arguments)
        ? (params.arguments as Record<string, unknown>)
        : {};

    if (!toolName) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32602, message: 'Invalid params: missing tool "name"' },
      };
    }

    const exists = MCP_TOOLS.some((t) => t.name === toolName);
    if (!exists) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32602, message: `Unknown tool "${toolName}"` },
      };
    }

    const result = executeTool(toolName, toolArgs);
    return { jsonrpc: '2.0', id, result };
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${req.method}` },
  };
}

export function startStdioServer(): void {
  let buffer = Buffer.alloc(0);
  let framingMode: 'ndjson' | 'content-length' = 'ndjson';

  const send = (payload: JsonRpcResponse): void => {
    const json = JSON.stringify(payload);
    if (framingMode === 'content-length') {
      const byteLen = Buffer.byteLength(json, 'utf8');
      process.stdout.write(`Content-Length: ${byteLen}\r\n\r\n${json}`);
    } else {
      process.stdout.write(`${json}\n`);
    }
  };

  const dispatchRawJson = (raw: string): void => {
    const trimmed = raw.trim();
    if (!trimmed) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      send({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error: invalid JSON payload' },
      });
      return;
    }
    const response = handleJsonRpcMessage(parsed);
    if (response) send(response);
  };

  const drainBuffer = (): void => {
    while (buffer.length > 0) {
      // Skip leading CR/LF whitespace between messages
      let leading = 0;
      while (leading < buffer.length && (buffer[leading] === 0x0d || buffer[leading] === 0x0a)) {
        leading++;
      }
      if (leading > 0) {
        buffer = buffer.subarray(leading);
      }
      if (buffer.length === 0) break;

      const headPreview = buffer.subarray(0, Math.min(32, buffer.length)).toString('ascii');
      if (/^Content-Length:/i.test(headPreview)) {
        framingMode = 'content-length';
        const headerEnd = buffer.indexOf('\r\n\r\n');
        if (headerEnd === -1) break;
        const headerText = buffer.subarray(0, headerEnd).toString('ascii');
        const lenMatch = /Content-Length:\s*(\d+)/i.exec(headerText);
        if (!lenMatch?.[1]) {
          buffer = buffer.subarray(headerEnd + 4);
          continue;
        }
        const bodyLen = Number.parseInt(lenMatch[1], 10);
        const bodyStart = headerEnd + 4;
        if (buffer.length < bodyStart + bodyLen) break;
        const body = buffer.subarray(bodyStart, bodyStart + bodyLen).toString('utf8');
        buffer = buffer.subarray(bodyStart + bodyLen);
        dispatchRawJson(body);
      } else {
        const newlineIdx = buffer.indexOf(0x0a);
        if (newlineIdx === -1) break;
        const line = buffer.subarray(0, newlineIdx).toString('utf8');
        buffer = buffer.subarray(newlineIdx + 1);
        dispatchRawJson(line);
      }
    }
  };

  process.stdin.on('data', (chunk: Buffer | string) => {
    const next = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
    buffer = Buffer.concat([buffer, next]);
    drainBuffer();
  });

  process.stdin.on('end', () => {
    if (buffer.length > 0) {
      const remaining = buffer.toString('utf8').trim();
      buffer = Buffer.alloc(0);
      if (remaining && !/^Content-Length:/i.test(remaining)) {
        dispatchRawJson(remaining);
      }
    }
  });
}

const isEntrypoint =
  process.argv[1] !== undefined && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isEntrypoint) {
  startStdioServer();
}
