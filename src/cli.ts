#!/usr/bin/env bun
import { readFile, writeFile } from 'node:fs/promises';
import { basename } from 'node:path';
import { auditPem, rules, RULE_IDS, type Finding, type Report } from './engine/rules.ts';
import { formats, render, type Format } from './engine/export.ts';
import { serveMcp } from './mcp.ts';

const usage = `certlint check <bundle.pem|-> [--csr cert.csr] [--pem <pem>] [--format text|json|markdown|sarif|annotations] [--fail-on critical|high|medium|low|none] [--expiry-days 30] [-o report] [--summary file.md]
certlint rules
certlint mcp`;

async function readText(path: string, label: string): Promise<string> {
  const data = await readFile(path);
  if (data.byteLength > 5_000_000) throw new Error(`${label} exceeds 5 MB`);
  return data.toString('utf8');
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of process.stdin) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array);
    total += buffer.byteLength;
    if (total > 5_000_000) throw new Error('Input exceeds 5 MB');
    chunks.push(buffer);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function parseFlags(args: string[]): { positional: string[]; flags: Map<string, string | true> } {
  const positional: string[] = [];
  const flags = new Map<string, string | true>();
  const valueFlags = new Set([
    '--format',
    '--fail-on',
    '-o',
    '--output',
    '--summary',
    '--csr',
    '--pem',
    '--expiry-days',
  ]);
  const boolFlags = new Set(['--help', '-h']);
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--') {
      positional.push(...args.slice(i + 1));
      break;
    }
    if (arg.startsWith('-') && arg !== '-') {
      if (boolFlags.has(arg)) {
        flags.set(arg, true);
        continue;
      }
      if (!valueFlags.has(arg) || i + 1 >= args.length || flags.has(arg))
        throw new Error(usage);
      flags.set(arg, args[++i]);
      continue;
    }
    positional.push(arg);
  }
  return { positional, flags };
}

const severityRank: Record<Finding['severity'], number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function failOnRank(raw: string): number {
  const key = raw.trim().toLowerCase();
  if (key === 'none' || key === 'never' || key === 'off') return Number.POSITIVE_INFINITY;
  if (key === 'critical') return 4;
  if (key === 'high') return 3;
  if (key === 'medium') return 2;
  if (key === 'low') return 1;
  if (key === 'info') return 0;
  throw new Error(`Unknown --fail-on level: ${raw}`);
}

function expiryDaysFlag(raw: string | true | undefined): number {
  if (raw === undefined) return 30;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < 1 || value > 3650)
    throw new Error('--expiry-days must be an integer between 1 and 3650');
  return value;
}

async function main(argv: string[]): Promise<number> {
  const [command, ...rest] = argv;
  if (!command || command === '--help' || command === '-h') {
    console.log(usage);
    return command ? 0 : 2;
  }
  if (command === 'mcp') {
    await serveMcp();
    return 0;
  }
  if (command === 'rules') {
    for (const id of RULE_IDS) {
      const rule = rules[id];
      console.log(`${rule.id} ${rule.severity.toUpperCase()} ${rule.title} — ${rule.summary}`);
    }
    return 0;
  }
  if (command !== 'check') throw new Error(usage);
  const { positional, flags } = parseFlags(rest);
  if (flags.has('--help') || flags.has('-h')) {
    console.log(usage);
    return 0;
  }
  const format = (flags.get('--format') as Format | undefined) ?? 'text';
  if (!formats.includes(format)) throw new Error(`Unknown format: ${String(format)}`);
  const threshold = failOnRank((flags.get('--fail-on') as string | undefined) ?? 'low');
  const expiryDays = expiryDaysFlag(flags.get('--expiry-days'));

  const chunks: string[] = [];
  let filename = 'bundle.pem';
  if (flags.has('--pem')) {
    const value = String(flags.get('--pem'));
    chunks.push(value.startsWith('@') ? await readText(value.slice(1), 'PEM input') : value);
    filename = 'inline.pem';
  }
  if (flags.has('--csr')) {
    const csrPath = String(flags.get('--csr'));
    chunks.push(csrPath === '-' ? await readStdin() : await readText(csrPath, 'CSR file'));
  }
  if (positional.length > 1) throw new Error(usage);
  const path = positional[0];
  if (path !== undefined) {
    const raw = path === '-' ? await readStdin() : await readText(path, 'Input file');
    chunks.unshift(raw);
    if (path !== '-') filename = basename(path);
  }
  if (!chunks.length && !flags.has('--csr'))
    throw new Error('Expected an input file, --pem or --csr');

  const report: Report = auditPem(chunks.join('\n'), { filename, expiryDays });

  const result = render(report, format);
  const outputPath = (flags.get('-o') ?? flags.get('--output')) as string | undefined;
  if (outputPath) await writeFile(outputPath, result + '\n');
  else console.log(result);
  const summaryPath = flags.get('--summary') as string | undefined;
  if (summaryPath) await writeFile(summaryPath, render(report, 'markdown') + '\n');
  if (report.errors.length) return 2;
  const failed = report.findings.some((finding) => severityRank[finding.severity] >= threshold);
  return failed ? 1 : 0;
}

try {
  process.exitCode = await main(process.argv.slice(2));
} catch (error) {
  console.error(
    'certlint:',
    error instanceof Error ? error.message.replace(/[\r\n]+/g, ' ') : 'Command failed',
  );
  process.exitCode = 2;
}
