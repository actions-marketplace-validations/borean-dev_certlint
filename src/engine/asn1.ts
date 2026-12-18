/** Pure TypeScript ASN.1 DER parser, encoder primitives and PEM/base64 helpers. No Node or Bun APIs. */

export class Asn1Error extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'Asn1Error';
  }
}

export interface Asn1Node {
  tagClass: number;
  constructed: boolean;
  tag: number;
  offset: number;
  contentStart: number;
  contentEnd: number;
  end: number;
  children: Asn1Node[];
}

export const TAG = {
  BOOLEAN: 1,
  INTEGER: 2,
  BIT_STRING: 3,
  OCTET_STRING: 4,
  NULL: 5,
  OID: 6,
  UTF8_STRING: 12,
  SEQUENCE: 16,
  SET: 17,
  PRINTABLE_STRING: 19,
  T61_STRING: 20,
  IA5_STRING: 22,
  UTC_TIME: 23,
  GENERALIZED_TIME: 24,
  BMP_STRING: 30,
} as const;

const MAX_DEPTH = 40;

function parseNode(bytes: Uint8Array, offset: number, end: number, depth: number): Asn1Node {
  if (depth > MAX_DEPTH) throw new Asn1Error('ASN.1 nesting is too deep');
  if (offset >= end) throw new Asn1Error('Unexpected end of ASN.1 input');
  const first = bytes[offset];
  const tagClass = first >> 6;
  const constructed = (first & 0x20) !== 0;
  let tag = first & 0x1f;
  let cursor = offset + 1;
  if (tag === 0x1f) {
    tag = 0;
    let count = 0;
    for (;;) {
      if (cursor >= end) throw new Asn1Error('Truncated ASN.1 high-tag-number');
      const b = bytes[cursor++];
      tag = tag * 128 + (b & 0x7f);
      count += 1;
      if (!(b & 0x80)) break;
      if (count > 4) throw new Asn1Error('ASN.1 tag number is too large');
    }
  }
  if (cursor >= end) throw new Asn1Error('Truncated ASN.1 length');
  const lenByte = bytes[cursor++];
  let length: number;
  if (lenByte < 0x80) {
    length = lenByte;
  } else if (lenByte === 0x80) {
    throw new Asn1Error('Indefinite ASN.1 length is not valid DER');
  } else {
    const count = lenByte & 0x7f;
    if (count > 4) throw new Asn1Error('ASN.1 length is too large');
    if (cursor + count > end) throw new Asn1Error('Truncated ASN.1 long-form length');
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + bytes[cursor++];
    if (!Number.isSafeInteger(length)) throw new Asn1Error('ASN.1 length overflows');
  }
  const contentStart = cursor;
  const contentEnd = contentStart + length;
  if (contentEnd > end) throw new Asn1Error('ASN.1 value exceeds input bounds');
  const children: Asn1Node[] = [];
  if (constructed) {
    let p = contentStart;
    while (p < contentEnd) {
      const child = parseNode(bytes, p, contentEnd, depth + 1);
      children.push(child);
      p = child.end;
    }
    if (p !== contentEnd) throw new Asn1Error('Malformed constructed ASN.1 value');
  }
  return {
    tagClass,
    constructed,
    tag,
    offset,
    contentStart,
    contentEnd,
    end: contentEnd,
    children,
  };
}

export function parseDer(bytes: Uint8Array): Asn1Node {
  if (!bytes || bytes.length === 0) throw new Asn1Error('Empty ASN.1 input');
  const node = parseNode(bytes, 0, bytes.length, 0);
  if (node.end !== bytes.length) throw new Asn1Error('Trailing bytes after ASN.1 value');
  return node;
}

export function isUniversal(node: Asn1Node | undefined, tag: number, constructed?: boolean): boolean {
  if (!node || node.tagClass !== 0 || node.tag !== tag) return false;
  return constructed === undefined ? true : node.constructed === constructed;
}

export function isContext(node: Asn1Node | undefined, tag: number, constructed?: boolean): boolean {
  if (!node || node.tagClass !== 2 || node.tag !== tag) return false;
  return constructed === undefined ? true : node.constructed === constructed;
}

export function contentOf(bytes: Uint8Array, node: Asn1Node): Uint8Array {
  return bytes.subarray(node.contentStart, node.contentEnd);
}

export function unorderedBytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

export function bytesToLatin1(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]);
  return out;
}

/** Decode any supported ASN.1 string node. */
export function decodeAsn1String(node: Asn1Node, bytes: Uint8Array): string {
  const content = contentOf(bytes, node);
  if (node.tag === TAG.UTF8_STRING) return new TextDecoder('utf-8').decode(content);
  if (node.tag === TAG.BMP_STRING) {
    let out = '';
    for (let i = 0; i + 1 < content.length; i += 2)
      out += String.fromCharCode((content[i] << 8) | content[i + 1]);
    return out;
  }
  return bytesToLatin1(content);
}

/** Decode a DER OID content into dotted form. */
export function decodeOidBytes(content: Uint8Array): string {
  if (content.length === 0) throw new Asn1Error('Empty OID');
  const values: number[] = [];
  let value = 0;
  let inProgress = false;
  for (let i = 0; i < content.length; i++) {
    const b = content[i];
    if (!inProgress && b === 0x80) throw new Asn1Error('Non-minimal OID subidentifier');
    inProgress = true;
    value = value * 128 + (b & 0x7f);
    if (!Number.isSafeInteger(value)) throw new Asn1Error('OID subidentifier overflows');
    if (!(b & 0x80)) {
      values.push(value);
      value = 0;
      inProgress = false;
    }
  }
  if (inProgress) throw new Asn1Error('Truncated OID subidentifier');
  const first = values.shift()!;
  const arcs: number[] = [];
  if (first < 40) arcs.push(0, first);
  else if (first < 80) arcs.push(1, first - 40);
  else arcs.push(2, first - 80);
  for (const v of values) arcs.push(v);
  return arcs.join('.');
}

export function decodeOid(node: Asn1Node, bytes: Uint8Array): string {
  if (!isUniversal(node, TAG.OID)) throw new Asn1Error('Expected OBJECT IDENTIFIER');
  return decodeOidBytes(contentOf(bytes, node));
}

/** Signed DER INTEGER for small, fixed-range fields only. */
export function decodeSmallInteger(node: Asn1Node, bytes: Uint8Array, maxBytes: 1 | 2): number {
  if (!isUniversal(node, TAG.INTEGER, false)) throw new Asn1Error('Expected INTEGER');
  const length = node.contentEnd - node.contentStart;
  if (!length) throw new Asn1Error('Empty INTEGER');
  if (length > maxBytes) throw new Asn1Error('INTEGER too large');
  const first = bytes[node.contentStart];
  const signed = first >= 128 ? first - 256 : first;
  return length === 1 ? signed : signed * 256 + bytes[node.contentStart + 1];
}

export function decodeBoolean(node: Asn1Node, bytes: Uint8Array): boolean {
  if (!isUniversal(node, TAG.BOOLEAN)) throw new Asn1Error('Expected BOOLEAN');
  const content = contentOf(bytes, node);
  if (content.length !== 1) throw new Asn1Error('Invalid BOOLEAN');
  return content[0] !== 0;
}

export function decodeBitString(node: Asn1Node, bytes: Uint8Array): { bytes: Uint8Array; unusedBits: number } {
  if (!isUniversal(node, TAG.BIT_STRING)) throw new Asn1Error('Expected BIT STRING');
  const content = contentOf(bytes, node);
  if (content.length === 0) throw new Asn1Error('Empty BIT STRING');
  const unusedBits = content[0];
  if (unusedBits > 7) throw new Asn1Error('Invalid BIT STRING unused bits');
  if (content.length === 1 && unusedBits !== 0) throw new Asn1Error('Invalid empty BIT STRING padding');
  return { bytes: content.subarray(1), unusedBits };
}

export function decodeOctetString(node: Asn1Node, bytes: Uint8Array): Uint8Array {
  if (!isUniversal(node, TAG.OCTET_STRING)) throw new Asn1Error('Expected OCTET STRING');
  return contentOf(bytes, node);
}

/** Decode UTCTime or GeneralizedTime into epoch milliseconds (UTC). */
export function decodeTimeMs(node: Asn1Node, bytes: Uint8Array): number {
  const text = bytesToLatin1(contentOf(bytes, node));
  let year: number;
  let month: number;
  let day: number;
  let hour: number;
  let minute: number;
  let second = 0;
  let zone = 'Z';
  if (node.tag === TAG.UTC_TIME) {
    const match = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(Z|[+-]\d{4})$/.exec(text);
    if (!match) throw new Asn1Error('Invalid UTCTime');
    const yy = Number(match[1]);
    year = yy >= 50 ? 1900 + yy : 2000 + yy;
    month = Number(match[2]);
    day = Number(match[3]);
    hour = Number(match[4]);
    minute = Number(match[5]);
    second = match[6] ? Number(match[6]) : 0;
    zone = match[7];
  } else if (node.tag === TAG.GENERALIZED_TIME) {
    const match = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.(\d+))?(Z|[+-]\d{4})$/.exec(text);
    if (!match) throw new Asn1Error('Invalid GeneralizedTime');
    year = Number(match[1]);
    month = Number(match[2]);
    day = Number(match[3]);
    hour = Number(match[4]);
    minute = Number(match[5]);
    second = match[6] ? Number(match[6]) : 0;
    zone = match[8];
  } else {
    throw new Asn1Error('Expected Time value');
  }
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 60)
    throw new Asn1Error('Time fields out of range');
  let ms = Date.UTC(year, month - 1, day, hour, minute, Math.min(second, 59));
  if (second === 60) ms += 1000;
  if (zone !== 'Z') {
    const sign = zone[0] === '+' ? 1 : -1;
    const offsetMinutes = Number(zone.slice(1, 3)) * 60 + Number(zone.slice(3, 5));
    if (Number(zone.slice(1, 3)) > 23 || Number(zone.slice(3, 5)) > 59)
      throw new Asn1Error('Invalid timezone offset');
    ms -= sign * offsetMinutes * 60000;
  }
  return ms;
}

// ---------------------------------------------------------------------------
// DER encoding helpers (used by the deterministic synthetic fixture builder)
// ---------------------------------------------------------------------------

function encodeLength(length: number): Uint8Array {
  if (length < 0x80) return Uint8Array.of(length);
  const bytes: number[] = [];
  let remaining = length;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining = Math.floor(remaining / 256);
  }
  return Uint8Array.of(0x80 | bytes.length, ...bytes);
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) total += part.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function derTag(tagByte: number, content: Uint8Array): Uint8Array {
  return concatBytes(Uint8Array.of(tagByte), encodeLength(content.length), content);
}

export function derSequence(...items: Uint8Array[]): Uint8Array {
  return derTag(0x30, concatBytes(...items));
}

export function derSet(...items: Uint8Array[]): Uint8Array {
  return derTag(0x31, concatBytes(...items));
}

export function derNull(): Uint8Array {
  return Uint8Array.of(0x05, 0x00);
}

export function derBoolean(value: boolean): Uint8Array {
  return Uint8Array.of(0x01, 0x01, value ? 0xff : 0x00);
}

export function derIntegerBytes(unsigned: Uint8Array): Uint8Array {
  let start = 0;
  while (start < unsigned.length - 1 && unsigned[start] === 0) start++;
  let body = unsigned.subarray(start);
  if (body.length === 0) body = Uint8Array.of(0);
  if (body[0] & 0x80) body = concatBytes(Uint8Array.of(0), body);
  return derTag(0x02, body);
}

export function derIntegerNumber(value: number | bigint): Uint8Array {
  let n = typeof value === 'bigint' ? value : BigInt(value);
  if (n === 0n) return Uint8Array.of(0x02, 0x01, 0x00);
  if (n < 0n) throw new Asn1Error('Negative integers are not supported');
  const bytes: number[] = [];
  while (n > 0n) {
    bytes.unshift(Number(n & 0xffn));
    n >>= 8n;
  }
  return derIntegerBytes(Uint8Array.from(bytes));
}

export function derBitString(bytes: Uint8Array, unusedBits = 0): Uint8Array {
  return derTag(0x03, concatBytes(Uint8Array.of(unusedBits), bytes));
}

export function derOctetString(bytes: Uint8Array): Uint8Array {
  return derTag(0x04, bytes);
}

export function derOid(oid: string): Uint8Array {
  const arcs = oid.split('.').map((part) => {
    if (!/^\d+$/.test(part)) throw new Asn1Error(`Invalid OID: ${oid}`);
    return Number(part);
  });
  if (arcs.length < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39))
    throw new Asn1Error(`Invalid OID: ${oid}`);
  const values = [arcs[0] * 40 + arcs[1], ...arcs.slice(2)];
  const out: number[] = [];
  for (const value of values) {
    if (value === 0) {
      out.push(0);
      continue;
    }
    const chunks: number[] = [];
    let v = value;
    while (v > 0) {
      chunks.unshift(v & 0x7f);
      v = Math.floor(v / 128);
    }
    for (let i = 0; i < chunks.length; i++) out.push(i === chunks.length - 1 ? chunks[i] : chunks[i] | 0x80);
  }
  return derTag(0x06, Uint8Array.from(out));
}

export function derUtf8(value: string): Uint8Array {
  return derTag(0x0c, new TextEncoder().encode(value));
}

export function derPrintable(value: string): Uint8Array {
  return derTag(0x13, new TextEncoder().encode(value));
}

export function derIa5(value: string): Uint8Array {
  const bytes = new Uint8Array(value.length);
  for (let i = 0; i < value.length; i++) bytes[i] = value.charCodeAt(i) & 0x7f;
  return derTag(0x16, bytes);
}

function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

export function derUtcTime(date: Date): Uint8Array {
  const y = date.getUTCFullYear() % 100;
  const text = `${pad2(y)}${pad2(date.getUTCMonth() + 1)}${pad2(date.getUTCDate())}${pad2(
    date.getUTCHours(),
  )}${pad2(date.getUTCMinutes())}${pad2(date.getUTCSeconds())}Z`;
  return derTag(0x17, new TextEncoder().encode(text));
}

export function derGeneralizedTime(date: Date): Uint8Array {
  const text = `${String(date.getUTCFullYear()).padStart(4, '0')}${pad2(
    date.getUTCMonth() + 1,
  )}${pad2(date.getUTCDate())}${pad2(date.getUTCHours())}${pad2(date.getUTCMinutes())}${pad2(
    date.getUTCSeconds(),
  )}Z`;
  return derTag(0x18, new TextEncoder().encode(text));
}

/** RFC 5280 Time choice: UTCTime for 1950–2049, GeneralizedTime otherwise. */
export function derTime(date: Date): Uint8Array {
  const y = date.getUTCFullYear();
  return y >= 1950 && y <= 2049 ? derUtcTime(date) : derGeneralizedTime(date);
}

export function derExplicit(tagNumber: number, ...children: Uint8Array[]): Uint8Array {
  return derTag(0xa0 | tagNumber, concatBytes(...children));
}

export function derImplicitPrimitive(tagNumber: number, content: Uint8Array): Uint8Array {
  return derTag(0x80 | tagNumber, content);
}

export function derImplicitConstructed(tagNumber: number, ...children: Uint8Array[]): Uint8Array {
  return derTag(0xa0 | tagNumber, concatBytes(...children));
}

// ---------------------------------------------------------------------------
// Base64 / PEM helpers
// ---------------------------------------------------------------------------

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

export function base64Encode(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    out += B64_ALPHABET[b0 >> 2];
    out += B64_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
    out += i + 1 < bytes.length ? B64_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)] : '=';
    out += i + 2 < bytes.length ? B64_ALPHABET[b2 & 0x3f] : '=';
  }
  return out;
}

export function base64Decode(text: string): Uint8Array {
  const clean = text.replace(/\s+/g, '');
  if (!clean) return new Uint8Array(0);
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) throw new Asn1Error('Invalid base64 alphabet');
  const padding = clean.endsWith('==') ? 2 : clean.endsWith('=') ? 1 : 0;
  if (padding && clean.length % 4 !== 0) throw new Asn1Error('Invalid base64 padding');
  const body = padding ? clean.slice(0, clean.length - padding) : clean;
  if (body.length % 4 === 1) throw new Asn1Error('Invalid base64 length');
  const out: number[] = [];
  let i = 0;
  while (i < body.length) {
    const c0 = B64_ALPHABET.indexOf(body[i++]);
    const c1 = B64_ALPHABET.indexOf(body[i++]);
    if (c0 < 0 || c1 < 0) throw new Asn1Error('Invalid base64 character');
    out.push((c0 << 2) | (c1 >> 4));
    if (i < body.length) {
      const c2 = B64_ALPHABET.indexOf(body[i++]);
      if (c2 < 0) throw new Asn1Error('Invalid base64 character');
      out.push(((c1 & 0x0f) << 4) | (c2 >> 2));
      if (i < body.length) {
        const c3 = B64_ALPHABET.indexOf(body[i++]);
        if (c3 < 0) throw new Asn1Error('Invalid base64 character');
        out.push(((c2 & 0x03) << 6) | c3);
      }
    }
  }
  return Uint8Array.from(out);
}

export function bytesToPem(label: string, der: Uint8Array): string {
  const b64 = base64Encode(der);
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += 64) lines.push(b64.slice(i, i + 64));
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}
