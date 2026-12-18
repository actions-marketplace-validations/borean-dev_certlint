import {
  Asn1Error,
  TAG,
  base64Decode,
  bytesToLatin1,
  contentOf,
  decodeAsn1String,
  decodeBitString,
  decodeBoolean,
  decodeSmallInteger,
  decodeOid,
  decodeTimeMs,
  isContext,
  isUniversal,
  parseDer,
  type Asn1Node,
} from './asn1.ts';
import {
  CURVE_BITS,
  CURVE_NAMES,
  EKU_OIDS,
  EXTENSION_NAMES,
  EXTENSION_OIDS,
  EXTENSION_REQUEST_OID,
  KEY_ALG_OIDS,
  KEY_USAGE_NAMES,
  NAME_OIDS,
  SIGNATURE_ALG_NAMES,
} from './oids.ts';

export class X509ParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'X509ParseError';
  }
}

export interface NameAttribute {
  oid: string;
  short: string;
  value: string;
}

export interface X509Name {
  attributes: NameAttribute[];
  fields: Record<string, string>;
  display: string;
  canonical: string;
}

export interface GeneralNameEntry {
  type: string;
  value: string;
}

export interface BasicConstraints {
  ca: boolean;
  pathLen?: number;
}

export interface CertificateInfo {
  index: number;
  line: number;
  subject: string;
  issuer: string;
  subjectFields: Record<string, string>;
  issuerFields: Record<string, string>;
  serial: string;
  version: number;
  notBefore: string;
  notAfter: string;
  notBeforeMs: number;
  notAfterMs: number;
  daysRemaining: number;
  validityDays: number;
  keyAlgorithm: string;
  keyBits: number;
  keyCurve?: string;
  signatureAlgorithm: string;
  signatureOid: string;
  san: string[];
  sanAll: GeneralNameEntry[];
  hasSanExtension: boolean;
  basicConstraints: BasicConstraints | null;
  keyUsage: string[];
  eku: string[];
  isCA: boolean;
  selfSigned: boolean;
  isRoot: boolean;
}

export interface CsrInfo {
  index: number;
  line: number;
  subject: string;
  subjectFields: Record<string, string>;
  version: number;
  keyAlgorithm: string;
  keyBits: number;
  keyCurve?: string;
  signatureAlgorithm: string;
  signatureOid: string;
  san: string[];
  sanAll: GeneralNameEntry[];
  hasSanExtension: boolean;
  basicConstraints: BasicConstraints | null;
  keyUsage: string[];
  eku: string[];
}

export interface PrivateKeyInfo {
  index: number;
  line: number;
  type: string;
}

export interface ParsedCertificate {
  info: CertificateInfo;
  subjectCanonical: string;
  issuerCanonical: string;
  warnings: string[];
}

export interface ParsedCsr {
  info: CsrInfo;
  warnings: string[];
}

export interface PemScanResult {
  certificates: ParsedCertificate[];
  csrs: ParsedCsr[];
  privateKeys: PrivateKeyInfo[];
  errors: string[];
}

interface ExtensionParse {
  san: GeneralNameEntry[];
  hasSanExtension: boolean;
  basicConstraints: BasicConstraints | null;
  keyUsage: string[];
  eku: string[];
  warnings: string[];
}

function parseName(node: Asn1Node, der: Uint8Array): X509Name {
  if (!isUniversal(node, TAG.SEQUENCE, true)) throw new X509ParseError('Expected Name SEQUENCE');
  const attributes: NameAttribute[] = [];
  const fields: Record<string, string> = {};
  const rdns: string[] = [];
  for (const rdn of node.children) {
    if (!isUniversal(rdn, TAG.SET, true)) throw new X509ParseError('Expected RDN SET');
    const parts: string[] = [];
    for (const atv of rdn.children) {
      if (!isUniversal(atv, TAG.SEQUENCE, true) || atv.children.length < 2)
        throw new X509ParseError('Expected AttributeTypeAndValue');
      const oid = decodeOid(atv.children[0], der);
      const valueNode = atv.children[1];
      const value = decodeAsn1String(valueNode, der);
      const short = NAME_OIDS[oid] ?? oid;
      attributes.push({ oid, short, value });
      if (!(short in fields)) fields[short] = value;
      parts.push(`${short}=${value}`);
    }
    rdns.push(parts.join(' + '));
  }
  const canonicalParts = attributes
    .map((attribute) => `${attribute.oid}=${attribute.value.trim().toLowerCase().replace(/\s+/g, ' ')}`)
    .sort();
  return {
    attributes,
    fields,
    display: rdns.join(', '),
    canonical: canonicalParts.join('|'),
  };
}

function bitLengthUnsigned(bytes: Uint8Array): number {
  let start = 0;
  while (start < bytes.length && bytes[start] === 0) start++;
  if (start === bytes.length) return 0;
  const first = bytes[start];
  return (bytes.length - start - 1) * 8 + (32 - Math.clz32(first));
}

interface KeyInfo {
  algorithm: string;
  bits: number;
  curve?: string;
}

function parseSpki(node: Asn1Node, der: Uint8Array): KeyInfo {
  if (!isUniversal(node, TAG.SEQUENCE, true) || node.children.length < 2)
    throw new X509ParseError('Expected SubjectPublicKeyInfo SEQUENCE');
  const algNode = node.children[0];
  if (!isUniversal(algNode, TAG.SEQUENCE, true) || algNode.children.length < 1)
    throw new X509ParseError('Expected AlgorithmIdentifier');
  const oid = decodeOid(algNode.children[0], der);
  const key = decodeBitString(node.children[1], der);
  if (oid === KEY_ALG_OIDS.rsaEncryption) {
    const rsa = parseDer(key.bytes);
    if (!isUniversal(rsa, TAG.SEQUENCE, true) || rsa.children.length < 2)
      throw new X509ParseError('Invalid RSA public key');
    const modulusContent = contentOf(key.bytes, rsa.children[0]);
    return { algorithm: 'RSA', bits: bitLengthUnsigned(modulusContent) };
  }
  if (oid === KEY_ALG_OIDS.ecPublicKey) {
    const params = algNode.children[1];
    if (params && isUniversal(params, TAG.OID)) {
      const curveOid = decodeOid(params, der);
      const curve = CURVE_NAMES[curveOid];
      const bits = CURVE_BITS[curveOid] ?? 0;
      return { algorithm: 'EC', bits, ...(curve ? { curve } : {}) };
    }
    return { algorithm: 'EC', bits: 0 };
  }
  if (oid === KEY_ALG_OIDS.ed25519) return { algorithm: 'Ed25519', bits: 256 };
  if (oid === KEY_ALG_OIDS.ed448) return { algorithm: 'Ed448', bits: 456 };
  if (oid === KEY_ALG_OIDS.x25519) return { algorithm: 'X25519', bits: 256 };
  if (oid === KEY_ALG_OIDS.x448) return { algorithm: 'X448', bits: 448 };
  if (oid === KEY_ALG_OIDS.dsa) {
    let bits = 0;
    const params = algNode.children[1];
    if (params && isUniversal(params, TAG.SEQUENCE, true) && params.children.length >= 1) {
      try {
        bits = bitLengthUnsigned(contentOf(der, params.children[0]));
      } catch {
        bits = 0;
      }
    }
    return { algorithm: 'DSA', bits };
  }
  return { algorithm: oid, bits: 0 };
}

function decodeIpAddress(content: Uint8Array): string {
  if (content.length === 4) return Array.from(content).join('.');
  if (content.length === 16) {
    const groups: string[] = [];
    for (let i = 0; i < 16; i += 2)
      groups.push(((content[i] << 8) | content[i + 1]).toString(16));
    return groups.join(':');
  }
  return Array.from(content)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function decodeGeneralName(node: Asn1Node, der: Uint8Array): GeneralNameEntry {
  if (node.tagClass !== 2) return { type: `tag-${node.tag}`, value: decodeAsn1String(node, der) };
  switch (node.tag) {
    case 1:
      return { type: 'rfc822Name', value: bytesToLatin1(contentOf(der, node)) };
    case 2:
      return { type: 'dNSName', value: bytesToLatin1(contentOf(der, node)) };
    case 6:
      return { type: 'uniformResourceIdentifier', value: bytesToLatin1(contentOf(der, node)) };
    case 7:
      return { type: 'iPAddress', value: decodeIpAddress(contentOf(der, node)) };
    case 4: {
      const nameNode = node.children[0];
      if (!nameNode) return { type: 'directoryName', value: '' };
      try {
        return { type: 'directoryName', value: parseName(nameNode, der).display };
      } catch {
        return { type: 'directoryName', value: 'invalid' };
      }
    }
    default:
      return { type: `generalName-${node.tag}`, value: bytesToLatin1(contentOf(der, node)) };
  }
}

function parseGeneralNames(sequence: Asn1Node, der: Uint8Array): GeneralNameEntry[] {
  if (!isUniversal(sequence, TAG.SEQUENCE, true)) throw new X509ParseError('SAN is not a SEQUENCE');
  return sequence.children.map((child) => decodeGeneralName(child, der));
}

function parseBasicConstraints(der: Uint8Array): BasicConstraints {
  const root = parseDer(der);
  if (!isUniversal(root, TAG.SEQUENCE, true)) throw new X509ParseError('Invalid BasicConstraints');
  let ca = false;
  let pathLen: number | undefined;
  let index = 0;
  if (root.children[index] && isUniversal(root.children[index], TAG.BOOLEAN)) {
    ca = decodeBoolean(root.children[index], der);
    index++;
  }
  if (root.children[index] && isUniversal(root.children[index], TAG.INTEGER)) {
    pathLen = decodeSmallInteger(root.children[index], der, 2);
    if (pathLen < 0 || pathLen > 1024) throw new X509ParseError('Invalid pathLenConstraint');
  }
  return pathLen === undefined ? { ca } : { ca, pathLen };
}

function parseKeyUsage(der: Uint8Array): string[] {
  const root = parseDer(der);
  const bits = decodeBitString(root, der);
  const totalBits = bits.bytes.length * 8 - bits.unusedBits;
  const names: string[] = [];
  for (let index = 0; index < Math.min(totalBits, KEY_USAGE_NAMES.length); index++) {
    const byte = bits.bytes[index >> 3];
    if (byte & (0x80 >> (index & 7))) names.push(KEY_USAGE_NAMES[index]);
  }
  return names;
}

function parseEku(der: Uint8Array): string[] {
  const root = parseDer(der);
  if (!isUniversal(root, TAG.SEQUENCE, true)) throw new X509ParseError('Invalid EKU');
  return root.children.map((child) => {
    const oid = decodeOid(child, der);
    return EKU_OIDS[oid] ?? oid;
  });
}

function parseExtensions(sequence: Asn1Node, der: Uint8Array, context: string): ExtensionParse {
  const result: ExtensionParse = {
    san: [],
    hasSanExtension: false,
    basicConstraints: null,
    keyUsage: [],
    eku: [],
    warnings: [],
  };
  if (!isUniversal(sequence, TAG.SEQUENCE, true)) {
    result.warnings.push(`${context}: extensions are not a SEQUENCE`);
    return result;
  }
  for (const extension of sequence.children) {
    if (!isUniversal(extension, TAG.SEQUENCE, true) || extension.children.length < 2) {
      result.warnings.push(`${context}: malformed extension entry`);
      continue;
    }
    let oid: string;
    try {
      oid = decodeOid(extension.children[0], der);
    } catch {
      result.warnings.push(`${context}: extension with invalid OID`);
      continue;
    }
    const name = EXTENSION_NAMES[oid] ?? oid;
    const valueNode = extension.children[extension.children.length - 1];
    if (!isUniversal(valueNode, TAG.OCTET_STRING)) {
      result.warnings.push(`${context}: extension ${name} is missing an OCTET STRING value`);
      continue;
    }
    const valueBytes = contentOf(der, valueNode);
    try {
      if (oid === EXTENSION_OIDS.subjectAltName) {
        result.hasSanExtension = true;
        result.san = parseGeneralNames(parseDer(valueBytes), valueBytes);
      } else if (oid === EXTENSION_OIDS.basicConstraints) {
        result.basicConstraints = parseBasicConstraints(valueBytes);
      } else if (oid === EXTENSION_OIDS.keyUsage) {
        result.keyUsage = parseKeyUsage(valueBytes);
      } else if (oid === EXTENSION_OIDS.extKeyUsage) {
        result.eku = parseEku(valueBytes);
      }
    } catch (error) {
      result.warnings.push(
        `${context}: extension ${name} could not be decoded (${error instanceof Error ? error.message : 'invalid'})`,
      );
    }
  }
  return result;
}

function parseAlgorithmIdentifier(node: Asn1Node, der: Uint8Array): { oid: string; name: string } {
  if (!isUniversal(node, TAG.SEQUENCE, true) || node.children.length < 1)
    throw new X509ParseError('Expected AlgorithmIdentifier SEQUENCE');
  const oid = decodeOid(node.children[0], der);
  return { oid, name: SIGNATURE_ALG_NAMES[oid] ?? oid };
}

export function parseCertificateDer(
  der: Uint8Array,
  meta: { index?: number; line?: number; now?: number } = {},
): ParsedCertificate {
  const index = meta.index ?? 0;
  const line = meta.line ?? 1;
  const now = meta.now ?? Date.now();
  const root = parseDer(der);
  if (!isUniversal(root, TAG.SEQUENCE, true) || root.children.length < 3)
    throw new X509ParseError('Certificate is not a SEQUENCE of three elements');
  const tbs = root.children[0];
  if (!isUniversal(tbs, TAG.SEQUENCE, true))
    throw new X509ParseError('TBSCertificate is not a SEQUENCE');
  const signature = parseAlgorithmIdentifier(root.children[1], der);
  const children = tbs.children;
  let cursor = 0;
  let version = 1;
  if (isContext(children[cursor], 0, true)) {
    const versionNode = children[cursor].children[0];
    if (!versionNode) throw new X509ParseError('Malformed version field');
    version = decodeSmallInteger(versionNode, der, 1) + 1;
    cursor++;
  }
  const serialNode = children[cursor++];
  if (!serialNode || !isUniversal(serialNode, TAG.INTEGER))
    throw new X509ParseError('Missing serial number');
  const serialContent = contentOf(der, serialNode);
  let serialStart = 0;
  while (serialStart < serialContent.length - 1 && serialContent[serialStart] === 0) serialStart++;
  const serial = Array.from(serialContent.subarray(serialStart))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
  cursor++; // inner signature AlgorithmIdentifier
  const issuerNode = children[cursor++];
  const validityNode = children[cursor++];
  const subjectNode = children[cursor++];
  const spkiNode = children[cursor++];
  if (!issuerNode || !validityNode || !subjectNode || !spkiNode)
    throw new X509ParseError('TBSCertificate is missing required fields');
  let extensionsNode: Asn1Node | undefined;
  while (cursor < children.length) {
    const child = children[cursor++];
    if (isContext(child, 3, true)) extensionsNode = child.children[0];
  }
  const issuer = parseName(issuerNode, der);
  const subject = parseName(subjectNode, der);
  if (!isUniversal(validityNode, TAG.SEQUENCE, true) || validityNode.children.length < 2)
    throw new X509ParseError('Invalid validity SEQUENCE');
  const notBeforeMs = decodeTimeMs(validityNode.children[0], der);
  const notAfterMs = decodeTimeMs(validityNode.children[1], der);
  const key = parseSpki(spkiNode, der);
  const warnings: string[] = [];
  const ext: ExtensionParse = extensionsNode
    ? parseExtensions(extensionsNode, der, `cert[${index}]`)
    : {
        san: [],
        hasSanExtension: false,
        basicConstraints: null,
        keyUsage: [],
        eku: [],
        warnings: [],
      };
  warnings.push(...ext.warnings);
  const selfSigned = subject.canonical === issuer.canonical;
  const isCA = ext.basicConstraints?.ca === true;
  const info: CertificateInfo = {
    index,
    line,
    subject: subject.display,
    issuer: issuer.display,
    subjectFields: subject.fields,
    issuerFields: issuer.fields,
    serial,
    version,
    notBefore: new Date(notBeforeMs).toISOString(),
    notAfter: new Date(notAfterMs).toISOString(),
    notBeforeMs,
    notAfterMs,
    daysRemaining: Math.floor((notAfterMs - now) / 86400000),
    validityDays: Math.round((notAfterMs - notBeforeMs) / 86400000),
    keyAlgorithm: key.algorithm,
    keyBits: key.bits,
    ...(key.curve ? { keyCurve: key.curve } : {}),
    signatureAlgorithm: signature.name,
    signatureOid: signature.oid,
    san: ext.san.filter((entry) => entry.type === 'dNSName').map((entry) => entry.value),
    sanAll: ext.san,
    hasSanExtension: ext.hasSanExtension,
    basicConstraints: ext.basicConstraints,
    keyUsage: ext.keyUsage,
    eku: ext.eku,
    isCA,
    selfSigned,
    isRoot: isCA && selfSigned,
  };
  return {
    info,
    subjectCanonical: subject.canonical,
    issuerCanonical: issuer.canonical,
    warnings,
  };
}

function extractCsrExtensions(attributesNode: Asn1Node, der: Uint8Array): Asn1Node | undefined {
  if (!isContext(attributesNode, 0, true)) return undefined;
  for (const attribute of attributesNode.children) {
    if (!isUniversal(attribute, TAG.SEQUENCE, true) || attribute.children.length < 2) continue;
    let oid: string;
    try {
      oid = decodeOid(attribute.children[0], der);
    } catch {
      continue;
    }
    if (oid !== EXTENSION_REQUEST_OID) continue;
    const values = attribute.children[1];
    if (!isUniversal(values, TAG.SET, true) || !values.children.length) continue;
    const value = values.children[0];
    if (!isUniversal(value, TAG.SEQUENCE, true)) continue;
    // Extensions ::= SEQUENCE OF Extension; tolerate an extra wrapping SEQUENCE.
    if (
      value.children.length &&
      isUniversal(value.children[0], TAG.SEQUENCE, true) &&
      value.children[0].children.length &&
      isUniversal(value.children[0].children[0], TAG.SEQUENCE, true)
    ) {
      return value.children[0];
    }
    return value;
  }
  return undefined;
}

export function parseCsrDer(
  der: Uint8Array,
  meta: { index?: number; line?: number } = {},
): ParsedCsr {
  const index = meta.index ?? 0;
  const line = meta.line ?? 1;
  const root = parseDer(der);
  if (!isUniversal(root, TAG.SEQUENCE, true) || root.children.length < 3)
    throw new X509ParseError('CSR is not a SEQUENCE of three elements');
  const infoNode = root.children[0];
  if (!isUniversal(infoNode, TAG.SEQUENCE, true) || infoNode.children.length < 3)
    throw new X509ParseError('CertificationRequestInfo is malformed');
  const signature = parseAlgorithmIdentifier(root.children[1], der);
  const infoChildren = infoNode.children;
  let cursor = 0;
  const versionNode = infoChildren[cursor];
  if (!versionNode || !isUniversal(versionNode, TAG.INTEGER))
    throw new X509ParseError('CSR version is missing');
  const version = decodeSmallInteger(versionNode, der, 1);
  cursor++;
  const subjectNode = infoChildren[cursor++];
  const spkiNode = infoChildren[cursor++];
  if (!subjectNode || !spkiNode) throw new X509ParseError('CSR is missing subject or public key');
  const subject = parseName(subjectNode, der);
  const key = parseSpki(spkiNode, der);
  const warnings: string[] = [];
  const attributesNode = infoChildren.slice(cursor).find((child) => isContext(child, 0, true));
  const extensionsNode = attributesNode ? extractCsrExtensions(attributesNode, der) : undefined;
  const ext: ExtensionParse = extensionsNode
    ? parseExtensions(extensionsNode, der, `csr[${index}]`)
    : {
        san: [],
        hasSanExtension: false,
        basicConstraints: null,
        keyUsage: [],
        eku: [],
        warnings: [],
      };
  warnings.push(...ext.warnings);
  const info: CsrInfo = {
    index,
    line,
    subject: subject.display,
    subjectFields: subject.fields,
    version,
    keyAlgorithm: key.algorithm,
    keyBits: key.bits,
    ...(key.curve ? { keyCurve: key.curve } : {}),
    signatureAlgorithm: signature.name,
    signatureOid: signature.oid,
    san: ext.san.filter((entry) => entry.type === 'dNSName').map((entry) => entry.value),
    sanAll: ext.san,
    hasSanExtension: ext.hasSanExtension,
    basicConstraints: ext.basicConstraints,
    keyUsage: ext.keyUsage,
    eku: ext.eku,
  };
  return { info, warnings };
}

const CERT_LABELS: Record<string, true> = {
  CERTIFICATE: true,
  'X509 CERTIFICATE': true,
};

const CSR_LABELS: Record<string, true> = {
  'CERTIFICATE REQUEST': true,
  'NEW CERTIFICATE REQUEST': true,
};

/** Scan PEM blocks in document order. Private key bodies are never decoded or retained. */
export function scanPem(raw: string, options: { now?: number } = {}): PemScanResult {
  const now = options.now ?? Date.now();
  const result: PemScanResult = { certificates: [], csrs: [], privateKeys: [], errors: [] };
  // Match boundaries, not whole blocks: an unmatched BEGIN must not rescan the suffix.
  const markers = /-----(BEGIN|END) ([A-Z0-9 ]+(?:-[A-Z0-9 ]+)*)-----/g;
  let offset = 0;
  let currentLine = 1;
  let open: { label: string; line: number; start: number } | undefined;
  for (const match of raw.matchAll(markers)) {
    const label = match[2];
    if (match[1] === 'BEGIN') {
      if (open) result.errors.push(`Unterminated ${open.label} block at line ${open.line}`);
      while (offset < match.index) {
        if (raw.charCodeAt(offset++) === 10) currentLine++;
      }
      open = { label, line: currentLine, start: match.index + match[0].length };
      if (label.endsWith('PRIVATE KEY')) {
        result.privateKeys.push({ index: result.privateKeys.length, line: currentLine, type: label });
      }
      continue;
    }
    if (!open || open.label !== label) continue;
    const { line, start } = open;
    open = undefined;
    if (!CERT_LABELS[label] && !CSR_LABELS[label]) continue;
    let der: Uint8Array;
    try {
      der = base64Decode(raw.slice(start, match.index));
    } catch (error) {
      result.errors.push(
        `${label.toLowerCase()} at line ${line}: ${error instanceof Error ? error.message : 'invalid base64'}`,
      );
      continue;
    }
    if (CERT_LABELS[label]) {
      try {
        const parsed = parseCertificateDer(der, {
          index: result.certificates.length,
          line,
          now,
        });
        result.certificates.push(parsed);
        result.errors.push(...parsed.warnings);
      } catch (error) {
        result.errors.push(
          `certificate at line ${line}: ${error instanceof Error ? error.message : 'invalid DER'}`,
        );
      }
    } else {
      try {
        const parsed = parseCsrDer(der, { index: result.csrs.length, line });
        result.csrs.push(parsed);
        result.errors.push(...parsed.warnings);
      } catch (error) {
        result.errors.push(
          `CSR at line ${line}: ${error instanceof Error ? error.message : 'invalid DER'}`,
        );
      }
    }
  }
  if (open) result.errors.push(`Unterminated ${open.label} block at line ${open.line}`);
  return result;
}

export function parseCertificatePem(pem: string, options: { now?: number } = {}): ParsedCertificate {
  const match = /-----BEGIN (?:X509 )?CERTIFICATE-----([\s\S]*?)-----END (?:X509 )?CERTIFICATE-----/.exec(pem);
  if (!match) throw new Asn1Error('No PEM certificate block found');
  return parseCertificateDer(base64Decode(match[1]), { index: 0, line: 1, now: options.now });
}

export function parseCsrPem(pem: string): ParsedCsr {
  const match = /-----BEGIN (?:NEW )?CERTIFICATE REQUEST-----([\s\S]*?)-----END (?:NEW )?CERTIFICATE REQUEST-----/.exec(
    pem,
  );
  if (!match) throw new Asn1Error('No PEM certificate request block found');
  return parseCsrDer(base64Decode(match[1]), { index: 0, line: 1 });
}
