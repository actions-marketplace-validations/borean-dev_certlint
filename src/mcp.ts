import { createInterface } from 'node:readline';
import { once } from 'node:events';
import { pathToFileURL } from 'node:url';
import { auditPem } from './engine/rules.ts';
import { isRecord } from './engine/guards.ts';

const protocols = ['2024-11-05', '2025-03-26', '2025-06-18', '2025-11-25'];

const tools = [
  {
    name: 'audit_x509_pem',
    description:
      'Audit an X.509 PEM bundle containing certificates, PKCS#10 CSRs and accidental private-key blocks for 14 deterministic hygiene rules (CL001-CL014): leaked private keys, expiry, imminent expiry, >398-day validity, weak RSA keys, SHA-1/MD5 signatures, missing SAN, wildcard SANs, self-signed leaves, broken chain ordering, bundled roots, missing serverAuth EKU, CA:TRUE leaves and weak CSRs. Returns decoded fields, findings and exact OpenSSL fix commands. Never echoes private key material.',
    inputSchema: {
      type: 'object',
      required: ['pem'],
      properties: {
        pem: {
          type: 'string',
          description: 'PEM bundle with CERTIFICATE, CERTIFICATE REQUEST and optional PRIVATE KEY blocks',
        },
        csr: { type: 'string', description: 'Optional additional PKCS#10 CSR PEM to audit with the bundle' },
        filename: { type: 'string', default: 'bundle.pem' },
      },
    },
  },
  {
    name: 'inspect_tls_chain',
    description:
      'Inspect an ordered TLS certificate chain PEM (or array of PEM certificates). Reports decoded Subject, Issuer, SANs, validity, key algorithm/bits, signature algorithm, BasicConstraints/KeyUsage/EKU, leaf position, issuer/subject chain links, bundled root CAs and all CL001-CL014 findings with fix commands. Never echoes private key material.',
    inputSchema: {
      type: 'object',
      required: ['chain'],
      properties: {
        chain: {
          description: 'PEM bundle string or array of PEM certificate strings in server-sent order',
          oneOf: [
            { type: 'string' },
            { type: 'array', items: { type: 'string' } },
          ],
        },
        filename: { type: 'string', default: 'fullchain.pem' },
      },
    },
  },
];

function finiteString(value: unknown, max: number): string | undefined {
  if (typeof value !== 'string' || !value.trim() || value.length > max) return undefined;
  return value;
}

export function rpc(line: string): Record<string, unknown> | undefined {
  let request: unknown;
  try {
    request = JSON.parse(line);
  } catch {
    return { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } };
  }
  if (
    !isRecord(request) ||
    request.jsonrpc !== '2.0' ||
    typeof request.method !== 'string' ||
    ('id' in request && request.id !== null && !['number', 'string'].includes(typeof request.id))
  ) {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid request' } };
  }
  if (!('id' in request)) return undefined;
  const id = request.id as string | number | null;
  const base = { jsonrpc: '2.0', id };
  const error = (code: number, message: string) => ({ ...base, error: { code, message } });
  const params = isRecord(request.params) ? request.params : {};
  if (request.method === 'initialize') {
    const requested = params.protocolVersion;
    return {
      ...base,
      result: {
        protocolVersion:
          typeof requested === 'string' && protocols.includes(requested)
            ? requested
            : '2025-06-18',
        capabilities: { tools: {} },
        serverInfo: { name: 'certlint', version: '1.0.0' },
      },
    };
  }
  if (request.method === 'ping') return { ...base, result: {} };
  if (request.method === 'tools/list') return { ...base, result: { tools } };
  if (request.method !== 'tools/call') return error(-32601, 'Method not found');
  const args = isRecord(params.arguments) ? params.arguments : {};
  const name = params.name;
  if (name !== 'audit_x509_pem' && name !== 'inspect_tls_chain')
    return error(-32602, 'Unknown tool');
  try {
    if (name === 'audit_x509_pem') {
      const pem = args.pem ?? args.bundle ?? args.content ?? args.certificate ?? args.cert;
      if (typeof pem !== 'string' || !pem.trim() || pem.length > 2_000_000)
        return error(-32602, 'Invalid tool or arguments');
      const csr = args.csr ?? args.certificateRequest;
      if (csr !== undefined && (typeof csr !== 'string' || csr.length > 1_000_000))
        return error(-32602, 'Invalid tool or arguments');
      const filename = finiteString(args.filename, 200) ?? 'bundle.pem';
      const raw = typeof csr === 'string' && csr.trim() ? `${pem}\n${csr}` : pem;
      const report = auditPem(raw, { filename: filename.trim().slice(0, 120) });
      if (
        report.errors.length &&
        report.scanned.certificates === 0 &&
        report.scanned.csrs === 0 &&
        report.scanned.privateKeys === 0
      ) {
        return {
          ...base,
          result: {
            isError: true,
            content: [{ type: 'text', text: report.errors.join('; ') }],
          },
        };
      }
      return { ...base, result: { content: [{ type: 'text', text: JSON.stringify(report) }] } };
    }
    const chainRaw = args.chain ?? args.pem ?? args.certificates ?? args.bundle;
    let chain: string | undefined;
    if (typeof chainRaw === 'string') chain = chainRaw;
    else if (Array.isArray(chainRaw) && chainRaw.length && chainRaw.every((item) => typeof item === 'string'))
      chain = chainRaw.join('\n');
    if (chain === undefined || !chain.trim() || chain.length > 2_000_000)
      return error(-32602, 'Invalid tool or arguments');
    const filename = finiteString(args.filename, 200) ?? 'fullchain.pem';
    const report = auditPem(chain, { filename: filename.trim().slice(0, 120) });
    if (
      report.errors.length &&
      report.scanned.certificates === 0 &&
      report.scanned.csrs === 0 &&
      report.scanned.privateKeys === 0
    ) {
      return {
        ...base,
        result: {
          isError: true,
          content: [{ type: 'text', text: report.errors.join('; ') }],
        },
      };
    }
    return { ...base, result: { content: [{ type: 'text', text: JSON.stringify(report) }] } };
  } catch (err) {
    return {
      ...base,
      result: {
        isError: true,
        content: [{ type: 'text', text: err instanceof Error ? err.message : 'Invalid arguments' }],
      },
    };
  }
}

export async function serveMcp(): Promise<void> {
  const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of lines) {
    if (!line.trim()) continue;
    const reply = rpc(line);
    if (reply && !process.stdout.write(JSON.stringify(reply) + '\n'))
      await once(process.stdout, 'drain');
  }
}
export const mcp = serveMcp;

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await serveMcp();
