import {
  Asn1Error,
  bytesToPem,
  concatBytes,
  derBitString,
  derBoolean,
  derExplicit,
  derIa5,
  derImplicitConstructed,
  derImplicitPrimitive,
  derIntegerBytes,
  derIntegerNumber,
  derNull,
  derOctetString,
  derOid,
  derPrintable,
  derSequence,
  derSet,
  derTime,
  derUtf8,
} from './asn1.ts';
import {
  CURVE_NAME_TO_OID,
  EKU_SHORT_TO_OID,
  EXTENSION_OIDS,
  EXTENSION_REQUEST_OID,
  KEY_ALG_OIDS,
  KEY_USAGE_NAMES,
  NAME_SHORT_TO_OID,
  SIGNATURE_ALG_OIDS,
} from './oids.ts';

export type NameInput = string | [string, string][];

export interface KeySpec {
  algorithm: 'RSA' | 'EC' | 'Ed25519' | 'Ed448';
  bits?: number;
  curve?: string;
}

export interface BasicConstraintsSpec {
  ca: boolean;
  pathLen?: number;
}

export interface SanEntrySpec {
  type: 'dNSName' | 'rfc822Name' | 'uniformResourceIdentifier' | 'iPAddress';
  value: string;
}

export interface ExtensionSpec {
  oid: string;
  critical?: boolean;
  value: Uint8Array;
}

export interface CertificateSpec {
  subject: NameInput;
  issuer?: NameInput;
  serial?: string;
  notBefore: Date;
  notAfter: Date;
  key: KeySpec;
  signatureAlgorithm?: string;
  san?: string[];
  sanEntries?: SanEntrySpec[];
  basicConstraints?: BasicConstraintsSpec;
  keyUsage?: string[];
  eku?: string[];
  extensions?: ExtensionSpec[];
  spkiDer?: Uint8Array;
  signatureBytes?: Uint8Array;
}

export interface CsrSpec {
  subject: NameInput;
  key: KeySpec;
  signatureAlgorithm?: string;
  san?: string[];
  sanEntries?: SanEntrySpec[];
  basicConstraints?: BasicConstraintsSpec;
  keyUsage?: string[];
  eku?: string[];
  extensions?: ExtensionSpec[];
  spkiDer?: Uint8Array;
  signatureBytes?: Uint8Array;
}

function parseNameInput(input: NameInput): { oid: string; short: string; value: string }[] {
  if (typeof input === 'string') {
    return input
      .split(',')
      .map((part) => part.trim())
      .filter(Boolean)
      .map((part) => {
        const eq = part.indexOf('=');
        if (eq <= 0) throw new Asn1Error(`Invalid name component: ${part}`);
        const short = part.slice(0, eq).trim();
        return { short, oid: NAME_SHORT_TO_OID[short] ?? short, value: part.slice(eq + 1).trim() };
      });
  }
  return input.map(([short, value]) => ({
    short,
    oid: NAME_SHORT_TO_OID[short] ?? short,
    value,
  }));
}

function encodeName(input: NameInput): Uint8Array {
  const attributes = parseNameInput(input);
  if (!attributes.length) return derSequence();
  const rdns = attributes.map((attribute) => {
    const value =
      attribute.short === 'C' || attribute.short === 'serialNumber'
        ? derPrintable(attribute.value)
        : attribute.short === 'emailAddress'
          ? derIa5(attribute.value)
          : derUtf8(attribute.value);
    return derSet(derSequence(derOid(attribute.oid), value));
  });
  return derSequence(...rdns);
}

function asciiBytes(value: string): Uint8Array {
  const bytes = new Uint8Array(value.length);
  for (let i = 0; i < value.length; i++) bytes[i] = value.charCodeAt(i) & 0x7f;
  return bytes;
}

function deterministicBytes(length: number, seed: number): Uint8Array {
  const bytes = new Uint8Array(length);
  for (let i = 0; i < length; i++) bytes[i] = (seed + i * 73 + ((i * i) % 251)) & 0xff;
  return bytes;
}

function algorithmIdentifier(nameOrOid: string, withNull: boolean): Uint8Array {
  const oid = SIGNATURE_ALG_OIDS[nameOrOid] ?? nameOrOid;
  return withNull ? derSequence(derOid(oid), derNull()) : derSequence(derOid(oid));
}

function rsaSpki(bits: number): { der: Uint8Array; bits: number } {
  const byteLength = Math.ceil(bits / 8);
  if (byteLength < 64 || bits % 8 !== 0)
    throw new Asn1Error('RSA fixtures require a whole number of bytes and at least 512 bits');
  const modulus = deterministicBytes(byteLength, 23);
  modulus[0] = 0x80 | (modulus[0] & 0x7f);
  const rsaPublicKey = derSequence(derIntegerBytes(modulus), derIntegerNumber(65537));
  const spki = derSequence(
    derSequence(derOid(KEY_ALG_OIDS.rsaEncryption), derNull()),
    derBitString(rsaPublicKey),
  );
  return { der: spki, bits };
}

function ecSpki(curveName: string): { der: Uint8Array; bits: number } {
  const oid = CURVE_NAME_TO_OID[curveName] ?? CURVE_NAME_TO_OID['P-256'];
  const bits = curveName === 'P-384' ? 384 : curveName === 'P-521' ? 521 : curveName === 'P-224' ? 224 : 256;
  const coordinateBytes = Math.ceil(bits / 8);
  const point = concatBytes(Uint8Array.of(0x04), deterministicBytes(coordinateBytes * 2, 41));
  const spki = derSequence(
    derSequence(derOid(KEY_ALG_OIDS.ecPublicKey), derOid(oid)),
    derBitString(point),
  );
  return { der: spki, bits };
}

function encodeSpki(key: KeySpec): { der: Uint8Array; bits: number } {
  if (key.algorithm === 'RSA') return rsaSpki(key.bits ?? 2048);
  if (key.algorithm === 'EC') return ecSpki(key.curve ?? 'P-256');
  if (key.algorithm === 'Ed25519') {
    const raw = deterministicBytes(32, 59);
    return {
      der: derSequence(derSequence(derOid(KEY_ALG_OIDS.ed25519)), derBitString(raw)),
      bits: 256,
    };
  }
  const raw = deterministicBytes(57, 67);
  return {
    der: derSequence(derSequence(derOid(KEY_ALG_OIDS.ed448)), derBitString(raw)),
    bits: 456,
  };
}

function encodeGeneralName(entry: SanEntrySpec): Uint8Array {
  if (entry.type === 'dNSName') return derImplicitPrimitive(2, asciiBytes(entry.value));
  if (entry.type === 'rfc822Name') return derImplicitPrimitive(1, asciiBytes(entry.value));
  if (entry.type === 'uniformResourceIdentifier')
    return derImplicitPrimitive(6, asciiBytes(entry.value));
  const parts = entry.value.split('.').map((part) => Number(part));
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255))
    throw new Asn1Error(`Invalid IPv4 SAN address: ${entry.value}`);
  return derImplicitPrimitive(7, Uint8Array.from(parts));
}

function encodeSanValue(dnsNames: string[], entries: SanEntrySpec[]): Uint8Array {
  const all: SanEntrySpec[] = [
    ...dnsNames.map((value) => ({ type: 'dNSName' as const, value })),
    ...entries,
  ];
  return derSequence(...all.map(encodeGeneralName));
}

function encodeBasicConstraintsValue(spec: BasicConstraintsSpec): Uint8Array {
  const parts: Uint8Array[] = [];
  if (spec.ca) parts.push(derBoolean(true));
  if (spec.pathLen !== undefined) parts.push(derIntegerNumber(spec.pathLen));
  return derSequence(...parts);
}

function encodeKeyUsageValue(names: string[]): Uint8Array {
  let highest = -1;
  for (const name of names) {
    const index = (KEY_USAGE_NAMES as readonly string[]).indexOf(name);
    if (index < 0) throw new Asn1Error(`Unknown key usage: ${name}`);
    if (index > highest) highest = index;
  }
  if (highest < 0) return derBitString(new Uint8Array(0), 0);
  const totalBits = highest + 1;
  const byteLength = Math.ceil(totalBits / 8);
  const bytes = new Uint8Array(byteLength);
  for (const name of names) {
    const index = (KEY_USAGE_NAMES as readonly string[]).indexOf(name);
    bytes[index >> 3] |= 0x80 >> (index & 7);
  }
  return derBitString(bytes, byteLength * 8 - totalBits);
}

function encodeEkuValue(names: string[]): Uint8Array {
  return derSequence(
    ...names.map((name) => derOid(EKU_SHORT_TO_OID[name] ?? name)),
  );
}

function buildExtensions(spec: {
  san?: string[];
  sanEntries?: SanEntrySpec[];
  basicConstraints?: BasicConstraintsSpec;
  keyUsage?: string[];
  eku?: string[];
  extensions?: ExtensionSpec[];
}): Uint8Array[] {
  const extensions: ExtensionSpec[] = [];
  if (spec.basicConstraints !== undefined) {
    extensions.push({
      oid: EXTENSION_OIDS.basicConstraints,
      critical: true,
      value: encodeBasicConstraintsValue(spec.basicConstraints),
    });
  }
  if (spec.keyUsage !== undefined) {
    extensions.push({
      oid: EXTENSION_OIDS.keyUsage,
      critical: true,
      value: encodeKeyUsageValue(spec.keyUsage),
    });
  }
  if (spec.eku !== undefined) {
    extensions.push({
      oid: EXTENSION_OIDS.extKeyUsage,
      value: encodeEkuValue(spec.eku),
    });
  }
  if (spec.san !== undefined || spec.sanEntries !== undefined) {
    extensions.push({
      oid: EXTENSION_OIDS.subjectAltName,
      value: encodeSanValue(spec.san ?? [], spec.sanEntries ?? []),
    });
  }
  if (spec.extensions) extensions.push(...spec.extensions);
  return extensions.map((extension) =>
    derSequence(
      derOid(extension.oid),
      ...(extension.critical ? [derBoolean(true)] : []),
      derOctetString(extension.value),
    ),
  );
}

function signatureBytesFor(spec: { signatureBytes?: Uint8Array }, spki: { bits: number }): Uint8Array {
  if (spec.signatureBytes) return spec.signatureBytes;
  const length = Math.max(64, Math.ceil(spki.bits / 8));
  return deterministicBytes(length, 97);
}

function sigAlgDer(nameOrOid: string): Uint8Array {
  const oid = SIGNATURE_ALG_OIDS[nameOrOid] ?? nameOrOid;
  return algorithmIdentifier(nameOrOid, oid.startsWith('1.2.840.113549.1.1') && oid !== '1.2.840.113549.1.1.10');
}

export function buildCertificateDer(spec: CertificateSpec): Uint8Array {
  const signatureAlgorithm = spec.signatureAlgorithm ?? (spec.key.algorithm === 'RSA' ? 'sha256WithRSAEncryption' : spec.key.algorithm === 'EC' ? 'ecdsaWithSHA256' : spec.key.algorithm === 'Ed25519' ? 'Ed25519' : 'Ed448');
  const sigAlgNode = sigAlgDer(signatureAlgorithm);
  const spki = spec.spkiDer ? { der: spec.spkiDer, bits: spec.key.bits ?? 2048 } : encodeSpki(spec.key);
  const extensions = buildExtensions(spec);
  const tbsParts: Uint8Array[] = [
    derExplicit(0, derIntegerNumber(2)),
    derIntegerBytes(parseSerial(spec.serial ?? '01')),
    sigAlgNode,
    encodeName(spec.issuer ?? spec.subject),
    derSequence(derTime(spec.notBefore), derTime(spec.notAfter)),
    encodeName(spec.subject),
    spki.der,
  ];
  if (extensions.length) tbsParts.push(derExplicit(3, derSequence(...extensions)));
  const tbs = derSequence(...tbsParts);
  const signature = signatureBytesFor(spec, spki);
  return derSequence(tbs, sigAlgDer(signatureAlgorithm), derBitString(signature));
}

function parseSerial(hex: string): Uint8Array {
  const clean = hex.replace(/[^0-9a-fA-F]/g, '');
  if (!clean.length || clean.length % 2 !== 0) throw new Asn1Error('Serial must be an even-length hex string');
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

export function buildCertificatePem(spec: CertificateSpec): string {
  return bytesToPem('CERTIFICATE', buildCertificateDer(spec));
}

export function buildCsrDer(spec: CsrSpec): Uint8Array {
  const signatureAlgorithm = spec.signatureAlgorithm ?? (spec.key.algorithm === 'RSA' ? 'sha256WithRSAEncryption' : spec.key.algorithm === 'EC' ? 'ecdsaWithSHA256' : spec.key.algorithm === 'Ed25519' ? 'Ed25519' : 'Ed448');
  const sigAlgNode = sigAlgDer(signatureAlgorithm);
  const spki = spec.spkiDer ? { der: spec.spkiDer, bits: spec.key.bits ?? 2048 } : encodeSpki(spec.key);
  const extensions = buildExtensions(spec);
  const infoParts: Uint8Array[] = [
    derIntegerNumber(0),
    encodeName(spec.subject),
    spki.der,
  ];
  if (extensions.length) {
    const attribute = derSequence(
      derOid(EXTENSION_REQUEST_OID),
      derSet(derSequence(...extensions)),
    );
    infoParts.push(derImplicitConstructed(0, attribute));
  }
  const info = derSequence(...infoParts);
  const signature = signatureBytesFor(spec, spki);
  return derSequence(info, sigAlgNode, derBitString(signature));
}

export function buildCsrPem(spec: CsrSpec): string {
  return bytesToPem('CERTIFICATE REQUEST', buildCsrDer(spec));
}

function pkcs1PrivateKeyDer(bits = 1024): Uint8Array {
  const byteLength = Math.ceil(bits / 8);
  const n = deterministicBytes(byteLength, 131);
  n[0] = 0x80 | (n[0] & 0x7f);
  const p = deterministicBytes(byteLength / 2, 151);
  p[0] = 0xc0 | (p[0] & 0x3f);
  const q = deterministicBytes(byteLength / 2, 173);
  q[0] = 0xc0 | (q[0] & 0x3f);
  const d = deterministicBytes(byteLength, 191);
  const dp = deterministicBytes(byteLength / 2, 211);
  const dq = deterministicBytes(byteLength / 2, 233);
  const qinv = deterministicBytes(byteLength / 2, 251);
  return derSequence(
    derIntegerNumber(0),
    derIntegerBytes(n),
    derIntegerNumber(65537),
    derIntegerBytes(d),
    derIntegerBytes(p),
    derIntegerBytes(q),
    derIntegerBytes(dp),
    derIntegerBytes(dq),
    derIntegerBytes(qinv),
  );
}

/** Structurally valid synthetic PKCS#8 (or PKCS#1) private key PEM with deterministic bytes. */
export function buildSyntheticPrivateKeyPem(format: 'pkcs8' | 'pkcs1' = 'pkcs8'): string {
  const pkcs1 = pkcs1PrivateKeyDer(1024);
  if (format === 'pkcs1') return bytesToPem('RSA PRIVATE KEY', pkcs1);
  const pkcs8 = derSequence(
    derIntegerNumber(0),
    derSequence(derOid(KEY_ALG_OIDS.rsaEncryption), derNull()),
    derOctetString(pkcs1),
  );
  return bytesToPem('PRIVATE KEY', pkcs8);
}
