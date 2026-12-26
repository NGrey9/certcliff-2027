import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import path from 'node:path';
import test from 'node:test';
import { buildSignedChainPem } from './helpers/x509-gen.ts';

const ROOT = path.resolve('.');
const MCP_SERVER_PATH = path.join(ROOT, 'src', 'mcp-server.ts');

async function runMcpSession(messages: object[], framing: 'ndjson' | 'content-length'): Promise<Array<Record<string, unknown>>> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [MCP_SERVER_PATH], {
      cwd: ROOT,
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];

    child.stdout.on('data', (chunk: Buffer) => stdoutChunks.push(chunk));
    child.stderr.on('data', (chunk: Buffer) => stderrChunks.push(chunk));
    child.on('error', reject);

    child.on('close', (code) => {
      if (code !== 0) {
        reject(new Error(`MCP server exited with code ${code}: ${Buffer.concat(stderrChunks).toString('utf8')}`));
        return;
      }
      const raw = Buffer.concat(stdoutChunks);
      const responses: Array<Record<string, unknown>> = [];

      if (framing === 'ndjson') {
        for (const line of raw.toString('utf8').split(/\r?\n/)) {
          const trimmed = line.trim();
          if (trimmed) responses.push(JSON.parse(trimmed));
        }
      } else {
        let buf = raw;
        while (buf.length > 0) {
          const sep = buf.indexOf('\r\n\r\n');
          if (sep === -1) break;
          const header = buf.subarray(0, sep).toString('ascii');
          const m = /Content-Length:\s*(\d+)/i.exec(header);
          if (!m?.[1]) break;
          const len = Number.parseInt(m[1], 10);
          const body = buf.subarray(sep + 4, sep + 4 + len).toString('utf8');
          responses.push(JSON.parse(body));
          buf = buf.subarray(sep + 4 + len);
        }
      }
      resolve(responses);
    });

    for (const msg of messages) {
      const json = JSON.stringify(msg);
      if (framing === 'content-length') {
        const len = Buffer.byteLength(json, 'utf8');
        child.stdin.write(`Content-Length: ${len}\r\n\r\n${json}`);
      } else {
        child.stdin.write(`${json}\n`);
      }
    }
    child.stdin.end();
  });
}

test('MCP stdio E2E subprocess test (NDJSON framing): initialize, tools/list, and all 3 tools', async () => {
  const breachChain = buildSignedChainPem({
    caKeySpec: 'ec-p256',
    leafKeySpec: 'ec-p384',
    leafDays: 140,
    leafCn: 'mcp-breach.example.com',
    caCn: 'MCP Legacy P-256 CA',
  });

  const messages = [
    {
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-11-25', clientInfo: { name: 'test-client', version: '1.0.0' }, capabilities: {} },
    },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'ping' },
    { jsonrpc: '2.0', id: 3, method: 'tools/list' },
    {
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: {
        name: 'certcliff_audit_pem',
        arguments: {
          pem: breachChain.fullchainPem,
          cutoffDate: '2027-03-15',
          referenceDate: '2026-12-26T12:00:00.000Z',
          sourceName: 'edge-fullchain.pem',
          automation: 'manual',
        },
      },
    },
    {
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: {
        name: 'certcliff_check_inventory',
        arguments: {
          inventory: [
            {
              commonName: 'ready.mcp.example',
              sans: ['ready.mcp.example'],
              lifetimeDays: 60,
              keyAlgorithm: 'ECDSA P-384',
              issuer: "Let's Encrypt E6 (P-384)",
              issuerKeyAlgorithm: 'ECDSA P-384',
              automation: 'cert-manager',
              acmeAri: true,
            },
          ],
          cutoffDate: '2027-03-15',
          referenceDate: '2026-12-26T12:00:00.000Z',
          format: 'json',
        },
      },
    },
    {
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: {
        name: 'certcliff_generate_acme_plan',
        arguments: {
          domains: ['mcp-breach.example.com', '*.edge.example.com'],
          target: 'all',
          keyAlgorithm: 'ecdsa-p384',
          durationDays: 60,
          email: 'security@example.com',
        },
      },
    },
    {
      jsonrpc: '2.0',
      id: 7,
      method: 'tools/call',
      params: {
        name: 'nonexistent_tool',
        arguments: {},
      },
    },
  ];

  const responses = await runMcpSession(messages, 'ndjson');
  assert.equal(responses.length, 7); // notification produces no response

  const initRes = responses[0] as { id: number; result: { serverInfo: { name: string }; protocolVersion: string } };
  assert.equal(initRes.id, 1);
  assert.equal(initRes.result.serverInfo.name, 'certcliff-2027-mcp');
  assert.equal(initRes.result.protocolVersion, '2025-11-25');

  const listRes = responses[2] as { id: number; result: { tools: Array<{ name: string }> } };
  assert.equal(listRes.id, 3);
  const toolNames = listRes.result.tools.map((t) => t.name);
  assert.deepEqual(toolNames, [
    'certcliff_audit_pem',
    'certcliff_check_inventory',
    'certcliff_generate_acme_plan',
  ]);

  const pemRes = responses[3] as { id: number; result: { content: Array<{ text: string }>; isError?: boolean } };
  assert.equal(pemRes.id, 4);
  assert.ok(!pemRes.result.isError);
  const pemReport = JSON.parse(pemRes.result.content[0]!.text);
  assert.equal(pemReport.status, 'CLIFF_VIOLATION');
  assert.equal(pemReport.exitCode, 2);
  assert.ok(pemReport.findings.some((f: { ruleId: string }) => f.ruleId === 'CC-CHROME164-P256-CA'));
  assert.ok(pemReport.findings.some((f: { ruleId: string }) => f.ruleId === 'CC-SC081-100D'));

  const invRes = responses[4] as { id: number; result: { content: Array<{ text: string }> } };
  const invReport = JSON.parse(invRes.result.content[0]!.text);
  assert.equal(invReport.status, 'PASS');
  assert.equal(invReport.score, 100);

  const planRes = responses[5] as { id: number; result: { content: Array<{ text: string }> } };
  const planDoc = JSON.parse(planRes.result.content[0]!.text);
  assert.ok(planDoc.certManagerYaml.includes('size: 384'));
  assert.ok(planDoc.certManagerYaml.includes('dns01:'));
  assert.ok(planDoc.caddyfile.includes('key_type p384'));
  assert.ok(planDoc.nginxAcmeSnippet.includes('--keylength ec-384'));

  const errRes = responses[6] as { id: number; error: { code: number; message: string } };
  assert.equal(errRes.id, 7);
  assert.equal(errRes.error.code, -32602);
});

test('MCP stdio E2E subprocess test (Content-Length LSP framing)', async () => {
  const responses = await runMcpSession(
    [
      { jsonrpc: '2.0', id: 10, method: 'initialize', params: { protocolVersion: '2025-11-25' } },
      { jsonrpc: '2.0', id: 11, method: 'tools/list' },
    ],
    'content-length',
  );
  assert.equal(responses.length, 2);
  assert.equal(responses[0]!.id, 10);
  assert.equal(responses[1]!.id, 11);
});
