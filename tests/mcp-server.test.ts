import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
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

test('Official MCP Registry server.json (2025-12-11), glama.json, Glama-ready Dockerfile/.dockerignore & SHA-pinned GHCR/OIDC workflows', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')) as { version: string };
  assert.ok(!fs.existsSync(path.join(ROOT, 'pro-pack')), 'Commercial pro-pack/ must not exist in public MIT repo');
  assert.ok(!fs.existsSync(path.join(ROOT, 'pro-packs')), 'Commercial pro-packs/ must not exist in public MIT repo');
  const rootFiles = fs.readdirSync(ROOT);
  assert.equal(
    rootFiles.some((f) => f.endsWith('.zip')),
    false,
    'Public MIT repo must not contain root .zip archives',
  );

  const serverJson = JSON.parse(fs.readFileSync(path.join(ROOT, 'server.json'), 'utf8')) as {
    $schema: string;
    name: string;
    title: string;
    description: string;
    version: string;
    websiteUrl: string;
    repository: { url: string; source: string; id: string };
    packages: Array<Record<string, unknown>>;
  };
  assert.equal(serverJson.$schema, 'https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json');
  assert.equal(serverJson.name, 'io.github.NGrey9/certcliff-2027');
  assert.equal(serverJson.version, pkg.version);
  assert.ok(serverJson.description.length >= 1 && serverJson.description.length <= 100);
  assert.equal(serverJson.websiteUrl, 'https://ngrey9.github.io/certcliff-2027/');
  assert.deepEqual(serverJson.repository, {
    url: 'https://github.com/NGrey9/certcliff-2027',
    source: 'github',
    id: '1512457626',
  });
  const ociPkg = serverJson.packages[0];
  assert.ok(ociPkg, 'server.json must include an OCI package entry');
  assert.equal(ociPkg.registryType, 'oci');
  assert.equal(ociPkg.identifier, `ghcr.io/ngrey9/certcliff-2027:v${pkg.version}`);
  assert.equal(ociPkg.runtimeHint, 'docker');
  assert.deepEqual(ociPkg.transport, { type: 'stdio' });
  assert.equal('registryBaseUrl' in ociPkg, false);
  assert.equal('version' in ociPkg, false);
  assert.equal('fileSha256' in ociPkg, false);

  const glamaJson = JSON.parse(fs.readFileSync(path.join(ROOT, 'glama.json'), 'utf8')) as {
    $schema: string;
    maintainers: string[];
  };
  assert.equal(glamaJson.$schema, 'https://glama.ai/mcp/schemas/server.json');
  assert.deepEqual(glamaJson.maintainers, ['NGrey9']);

  const dockerfile = fs.readFileSync(path.join(ROOT, 'Dockerfile'), 'utf8');
  assert.match(dockerfile, /^FROM node:24-alpine\b/m);
  assert.ok(dockerfile.includes('io.modelcontextprotocol.server.name="io.github.NGrey9/certcliff-2027"'));
  assert.match(dockerfile, /^USER certcliff\b/m);
  assert.match(dockerfile, /^CMD \["node", "src\/mcp-server\.ts"\]\s*$/m);

  const dockerignore = fs.readFileSync(path.join(ROOT, '.dockerignore'), 'utf8');
  for (const item of ['.git', '.github', 'docs', 'tests', 'pro-pack', 'pro-packs', '*.zip', '.env']) {
    assert.ok(dockerignore.split(/\r?\n/).some((line) => line.trim() === item), `.dockerignore missing ${item}`);
  }

  for (const wfName of ['ghcr.yml', 'mcp-registry-publish.yml']) {
    const yml = fs.readFileSync(path.join(ROOT, '.github', 'workflows', wfName), 'utf8');
    assert.equal(yml.includes('\t'), false, `${wfName} must not contain tabs`);
    assert.match(yml, /\bworkflow_dispatch:/);
    const uses = [...yml.matchAll(/^\s*uses:\s*([^\s#]+)/gm)].map((m) => m[1] ?? '');
    assert.ok(uses.length >= 3, `${wfName} expected >= 3 pinned actions`);
    for (const ref of uses) {
      assert.match(ref, /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@[0-9a-f]{40}$/, `Unpinned action in ${wfName}: ${ref}`);
    }
  }
});

test('1200x630 docs/og-card.png, OG/Twitter meta tags, llms.txt, robots.txt, sitemap.xml & VeriStack 8-server footer bar', () => {
  const docsDir = path.join(ROOT, 'docs');
  const pngBuf = fs.readFileSync(path.join(docsDir, 'og-card.png'));
  assert.equal(pngBuf.subarray(0, 8).toString('hex'), '89504e470d0a1a0a', 'docs/og-card.png missing PNG signature');
  assert.equal(pngBuf.readUInt32BE(16), 1200, 'docs/og-card.png width must be 1200');
  assert.equal(pngBuf.readUInt32BE(20), 630, 'docs/og-card.png height must be 630');

  const indexHtml = fs.readFileSync(path.join(docsDir, 'index.html'), 'utf8');
  for (const token of [
    '<meta property="og:title"',
    '<meta property="og:description"',
    '<meta property="og:image" content="https://ngrey9.github.io/certcliff-2027/og-card.png">',
    '<meta property="og:url" content="https://ngrey9.github.io/certcliff-2027/">',
    '<meta property="og:type" content="website">',
    '<meta name="twitter:card" content="summary_large_image">',
    '<meta name="twitter:image" content="https://ngrey9.github.io/certcliff-2027/og-card.png">',
    'VeriStack Studio &mdash; 8 Active Official MCP Registry Servers',
    'https://ngrey9.github.io/veristack-studio/',
    'https://ngrey9.github.io/veristack-studio/#mcp-bundle',
    'https://ngrey9.github.io/burnclamp/',
    'https://ngrey9.github.io/pinfence/',
    'https://ngrey9.github.io/hookguard/',
    'https://ngrey9.github.io/rowfence/',
  ]) {
    assert.ok(indexHtml.includes(token), `docs/index.html missing ${token}`);
  }
  for (const m of indexHtml.matchAll(/<a\b[^>]*target="_blank"[^>]*>/g)) {
    assert.match(m[0], /\brel="[^"]*noopener[^"]*noreferrer[^"]*"/, `target="_blank" link missing rel="noopener noreferrer": ${m[0]}`);
  }

  const readmeMd = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  for (const token of [
    'VeriStack Studio — 8 Active Official MCP Registry Servers',
    'https://ngrey9.github.io/veristack-studio/',
    'https://ngrey9.github.io/burnclamp/',
    'https://ngrey9.github.io/pinfence/',
    'https://ngrey9.github.io/hookguard/',
    'https://ngrey9.github.io/rowfence/',
    'https://buy.polar.sh/polar_cl_TrhWQPsqLPKw417NECe9P3SpXUyCEUv7LlsAE1LO8fC',
  ]) {
    assert.ok(readmeMd.includes(token), `README.md missing ${token}`);
  }

  const robots = fs.readFileSync(path.join(docsDir, 'robots.txt'), 'utf8');
  assert.match(robots, /Allow:\s*\//);
  assert.ok(robots.includes('Sitemap: https://ngrey9.github.io/certcliff-2027/sitemap.xml'));

  const sitemap = fs.readFileSync(path.join(docsDir, 'sitemap.xml'), 'utf8');
  const locs = [...sitemap.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1] ?? '');
  assert.equal(locs.length, 5);
  for (const loc of locs) {
    assert.ok(loc.startsWith('https://ngrey9.github.io/certcliff-2027/'), `Unexpected sitemap loc: ${loc}`);
    const rel = loc.slice('https://ngrey9.github.io/certcliff-2027/'.length) || 'index.html';
    assert.ok(fs.existsSync(path.join(docsDir, rel)), `sitemap.xml references missing docs/${rel}`);
  }

  const llms = fs.readFileSync(path.join(docsDir, 'llms.txt'), 'utf8');
  for (const token of [
    'io.github.NGrey9/certcliff-2027',
    'ghcr.io/ngrey9/certcliff-2027:v1.0.1',
    'https://github.com/NGrey9/certcliff-2027',
    'https://ngrey9.github.io/certcliff-2027/',
    'https://buy.polar.sh/polar_cl_MEMuHSn6WPp6FbUtZcr0HiwLJ9Tx3j2Ts3VmF4XzAHy',
    'https://buy.polar.sh/polar_cl_6Gcbn4eWT1eNlTLQfqzgjVDH1lkpUSIHwB7PO0ttGcM',
    'https://buy.polar.sh/polar_cl_TrhWQPsqLPKw417NECe9P3SpXUyCEUv7LlsAE1LO8fC',
  ]) {
    assert.ok(llms.includes(token), `docs/llms.txt missing ${token}`);
  }
});
