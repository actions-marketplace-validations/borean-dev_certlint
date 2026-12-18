import { scanPem, type CertificateInfo, type CsrInfo, type PrivateKeyInfo, type ParsedCertificate } from './x509.ts';
import { WEAK_SIGNATURE_OIDS } from './oids.ts';

export type { CertificateInfo, CsrInfo, PrivateKeyInfo } from './x509.ts';

export type RuleId =
  | 'CL001'
  | 'CL002'
  | 'CL003'
  | 'CL004'
  | 'CL005'
  | 'CL006'
  | 'CL007'
  | 'CL008'
  | 'CL009'
  | 'CL010'
  | 'CL011'
  | 'CL012'
  | 'CL013'
  | 'CL014';

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface RuleInfo {
  id: RuleId;
  slug: string;
  title: string;
  severity: Severity;
  summary: string;
  why: string;
  fix: string;
  fixCommand: string;
}

export const rules: Record<RuleId, RuleInfo> = {
  CL001: {
    id: 'CL001',
    slug: 'private-key-in-bundle',
    title: 'Private key block included in bundle',
    severity: 'critical',
    summary: 'A PEM private key block was found in the certificate or configuration bundle.',
    why: 'Anyone who can read the repository, CI logs or deployment bundle can impersonate the service and decrypt recorded TLS sessions.',
    fix: 'Remove the private key from the bundle and Git history, rotate the key immediately, and load it only from a secret manager or CI secret.',
    fixCommand: `# Remove the PEM private key block from the bundle, purge it from Git history, then rotate:
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out server.key
chmod 600 server.key`,
  },
  CL002: {
    id: 'CL002',
    slug: 'expired-certificate',
    title: 'Expired certificate',
    severity: 'critical',
    summary: 'The certificate notAfter timestamp is in the past.',
    why: 'Clients reject expired certificates with a TLS handshake error, taking the endpoint offline for every browser and API client.',
    fix: 'Reissue the certificate from your CA with a fresh validity window and reload the TLS terminator.',
    fixCommand: `openssl x509 -in cert.pem -noout -enddate
# Reissue with your CA or ACME client, then reload:
certbot renew --force-renewal && systemctl reload nginx`,
  },
  CL003: {
    id: 'CL003',
    slug: 'imminent-expiry',
    title: 'Certificate expires within 30 days',
    severity: 'high',
    summary: 'The certificate expires in fewer than 30 days.',
    why: 'An imminent expiry turns into an outage as soon as the clock passes notAfter, and automated renewal may already be failing silently.',
    fix: 'Renew and deploy the certificate now, then verify the renewal timer and monitoring alert.',
    fixCommand: `openssl x509 -in cert.pem -noout -enddate
certbot renew --force-renewal && systemctl reload nginx`,
  },
  CL004: {
    id: 'CL004',
    slug: 'excessive-validity',
    title: 'Certificate validity exceeds 398 days',
    severity: 'medium',
    summary: 'The leaf certificate validity period is longer than the CA/B Forum 398-day maximum for public TLS certificates.',
    why: 'Browsers and Apple/Google trust stores reject public TLS certificates with lifetimes over 398 days, and long-lived keys widen revocation blind spots.',
    fix: 'Reissue the leaf certificate with a validity of 398 days or less (90 days is recommended).',
    fixCommand: `openssl x509 -req -in server.csr -CA intermediate.pem -CAkey intermediate.key -CAcreateserial \\
  -days 90 -sha256 -extfile server.ext -out cert.pem`,
  },
  CL005: {
    id: 'CL005',
    slug: 'weak-rsa-key',
    title: 'Weak RSA key (< 2048 bits)',
    severity: 'high',
    summary: 'The certificate public key is RSA smaller than 2048 bits.',
    why: '1024-bit RSA keys are below modern minimums and can be factored by well-funded attackers, enabling impersonation and decryption.',
    fix: 'Generate a new RSA key of at least 2048 bits (prefer 3072) or switch to ECDSA P-256, then reissue the certificate.',
    fixCommand: `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out server.key
openssl req -new -key server.key -sha256 -subj "/CN=example.com" \\
  -addext "subjectAltName=DNS:example.com,DNS:www.example.com" -out server.csr`,
  },
  CL006: {
    id: 'CL006',
    slug: 'deprecated-signature-algorithm',
    title: 'Deprecated signature algorithm (SHA-1/MD5)',
    severity: 'high',
    summary: 'The certificate is signed with a deprecated SHA-1 or MD5 based signature algorithm.',
    why: 'SHA-1 and MD5 collisions are practical; browsers and operating systems reject SHA-1 certificates and they signal stale issuing infrastructure.',
    fix: 'Reissue the certificate with a SHA-256 or stronger signature algorithm.',
    fixCommand: `openssl req -new -key server.key -sha256 -out server.csr
openssl x509 -req -in server.csr -CA intermediate.pem -CAkey intermediate.key \\
  -CAcreateserial -sha256 -days 90 -extfile server.ext -out cert.pem`,
  },
  CL007: {
    id: 'CL007',
    slug: 'missing-san',
    title: 'Missing subjectAltName (SAN)',
    severity: 'high',
    summary: 'The certificate has no subjectAltName DNS entries and relies only on the legacy Common Name.',
    why: 'Chrome, Safari, Firefox and Go/Rust TLS clients ignore CN-only certificates and reject them with ERR_CERT_COMMON_NAME_INVALID.',
    fix: 'Reissue the certificate with a subjectAltName extension listing every DNS hostname (and IP address) clients use.',
    fixCommand: `openssl req -new -key server.key -sha256 -subj "/CN=example.com" \\
  -addext "subjectAltName=DNS:example.com,DNS:www.example.com" -out server.csr`,
  },
  CL008: {
    id: 'CL008',
    slug: 'wildcard-san',
    title: 'Wildcard SAN on apex or multi-level',
    severity: 'high',
    summary: 'A wildcard subjectAltName is multi-level, malformed, targets an apex/TLD, or omits the apex domain.',
    why: 'Browsers only honor a single left-most "*" label; multi-level wildcards are rejected and wildcard certificates never cover the bare apex unless it is listed explicitly.',
    fix: 'Use explicit DNS SAN entries, keep at most a single left-most wildcard such as *.example.com, and add the bare apex domain when it is served.',
    fixCommand: `openssl req -new -key server.key -sha256 -subj "/CN=example.com" \\
  -addext "subjectAltName=DNS:example.com,DNS:www.example.com,DNS:*.example.com" -out server.csr`,
  },
  CL009: {
    id: 'CL009',
    slug: 'self-signed-leaf',
    title: 'Self-signed leaf certificate',
    severity: 'high',
    summary: 'The leaf certificate subject matches its issuer, so it is self-signed.',
    why: 'Browsers and public clients do not trust a self-signed leaf unless it is manually installed as a private root, and self-issued certs bypass CA policy checks.',
    fix: 'Issue the leaf from a trusted CA or internal intermediate and send the leaf plus intermediate chain.',
    fixCommand: `openssl x509 -req -in server.csr -CA intermediate.pem -CAkey intermediate.key \\
  -CAcreateserial -days 90 -sha256 -extfile server.ext -out cert.pem`,
  },
  CL010: {
    id: 'CL010',
    slug: 'broken-chain-order',
    title: 'Broken or unordered certificate chain',
    severity: 'high',
    summary: 'The leaf is not first in the TLS chain or a certificate issuer does not match the next certificate subject.',
    why: 'TLS servers must send the leaf first followed by each intermediate; out-of-order or mismatched chains cause server certificate verification failures in browsers and API clients.',
    fix: 'Order the bundle leaf → intermediate(s), excluding the root, and verify issuer/subject links with OpenSSL.',
    fixCommand: `cat leaf.pem intermediate.pem > fullchain.pem
openssl verify -untrusted intermediate.pem leaf.pem`,
  },
  CL011: {
    id: 'CL011',
    slug: 'root-ca-bundled',
    title: 'Root CA bundled in TLS chain',
    severity: 'medium',
    summary: 'A self-signed root CA certificate is included in the served TLS chain.',
    why: 'Clients already trust roots; sending the root bloats the handshake and can cause validation failures when the client uses a different root or path-building policy.',
    fix: 'Serve only the leaf certificate and its intermediates; keep the root in client trust stores only.',
    fixCommand: `cat leaf.pem intermediate.pem > fullchain.pem
grep -c "BEGIN CERTIFICATE" fullchain.pem`,
  },
  CL012: {
    id: 'CL012',
    slug: 'missing-server-auth-eku',
    title: 'Missing serverAuth Extended Key Usage',
    severity: 'medium',
    summary: 'The leaf certificate Extended Key Usage does not include serverAuth (id-kp-serverAuth).',
    why: 'Modern clients require serverAuth EKU on end-entity TLS certificates; without it the certificate may be rejected or accepted for the wrong purpose.',
    fix: 'Reissue the leaf with extendedKeyUsage=serverAuth (add clientAuth only if mutual TLS needs it).',
    fixCommand: `printf "basicConstraints=CA:FALSE\\nkeyUsage=digitalSignature,keyEncipherment\\nextendedKeyUsage=serverAuth\\nsubjectAltName=DNS:example.com,DNS:www.example.com\\n" > server.ext
openssl x509 -req -in server.csr -CA intermediate.pem -CAkey intermediate.key -CAcreateserial -days 90 -sha256 -extfile server.ext -out cert.pem`,
  },
  CL013: {
    id: 'CL013',
    slug: 'ca-true-on-leaf',
    title: 'CA:TRUE set on leaf certificate',
    severity: 'critical',
    summary: 'The leaf certificate has BasicConstraints CA:TRUE.',
    why: 'A CA-capable leaf can sign arbitrary certificates if its private key leaks, and clients may reject it or treat it as a trust anchor.',
    fix: 'Reissue the leaf with basicConstraints=CA:FALSE and appropriate keyUsage/EKU for a server certificate.',
    fixCommand: `printf "basicConstraints=CA:FALSE\\nkeyUsage=digitalSignature,keyEncipherment\\nextendedKeyUsage=serverAuth\\nsubjectAltName=DNS:example.com,DNS:www.example.com\\n" > server.ext
openssl x509 -req -in server.csr -CA intermediate.pem -CAkey intermediate.key -CAcreateserial -days 90 -sha256 -extfile server.ext -out cert.pem`,
  },
  CL014: {
    id: 'CL014',
    slug: 'csr-missing-san-or-weak-crypto',
    title: 'CSR missing SAN or using weak key/hash',
    severity: 'high',
    summary: 'A PKCS#10 CSR omits subjectAltName DNS entries or uses a weak RSA key or deprecated signature hash.',
    why: 'A CSR without SAN produces a CN-only certificate that browsers reject, and a CSR with a 1024-bit key or SHA-1 hash bakes weak crypto into the issued certificate.',
    fix: 'Regenerate the CSR with a 2048-bit or larger RSA key (or P-256), SHA-256 and an explicit subjectAltName extension.',
    fixCommand: `openssl req -new -newkey rsa:2048 -nodes -keyout server.key -sha256 \\
  -subj "/CN=example.com" \\
  -addext "subjectAltName=DNS:example.com,DNS:www.example.com" -out server.csr`,
  },
};

export const RULE_IDS: RuleId[] = [
  'CL001',
  'CL002',
  'CL003',
  'CL004',
  'CL005',
  'CL006',
  'CL007',
  'CL008',
  'CL009',
  'CL010',
  'CL011',
  'CL012',
  'CL013',
  'CL014',
];

export const ruleList: RuleInfo[] = RULE_IDS.map((id) => rules[id]);

export function rulePath(id: RuleId): string {
  return `/rules/${id.toLowerCase()}-${rules[id].slug}`;
}

export interface Finding {
  rule: RuleId;
  ruleId: RuleId;
  severity: Severity;
  title: string;
  message: string;
  target: 'certificate' | 'csr' | 'private-key' | 'chain' | 'bundle';
  location: string;
  file: string;
  line: number;
  fix: string;
}

export interface ChainInfo {
  length: number;
  leafIndex: number | null;
  ordered: boolean;
  issuerChainOk: boolean;
  rootsBundled: number;
  subjects: string[];
}

export interface ReportSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  rules: RuleId[];
}

export interface Report {
  product: 'certlint';
  version: '1.0.0';
  filename: string;
  generatedAt: string;
  findings: Finding[];
  byRule: Partial<Record<RuleId, number>>;
  summary: ReportSummary;
  scanned: { certificates: number; csrs: number; privateKeys: number; chain: boolean };
  certificates: CertificateInfo[];
  csrs: CsrInfo[];
  privateKeys: PrivateKeyInfo[];
  chain: ChainInfo | null;
  fixes: { rule: RuleId; title: string; command: string }[];
  errors: string[];
}

export interface AuditOptions {
  filename?: string;
  now?: number;
  expiryDays?: number;
}

const DAY_MS = 86400000;
const MAX_PUBLIC_VALIDITY_DAYS = 398;

function weakSignature(algorithm: string, oid: string): boolean {
  return Boolean(WEAK_SIGNATURE_OIDS[oid]) || /^(md5|sha1)/i.test(algorithm);
}

function analyzeChain(certs: ParsedCertificate[]): { info: ChainInfo; leafIndex: number; mismatches: { index: number; message: string; later: number }[]; roots: number[] } {
  let leafIndex = 0;
  if (certs.length > 1) {
    const found = certs.findIndex(
      (cert) => cert.info.eku.includes('serverAuth') || !cert.info.isCA,
    );
    if (found >= 0) leafIndex = found;
  }
  const mismatches: { index: number; message: string; later: number }[] = [];
  for (let index = 0; index < certs.length - 1; index++) {
    const child = certs[index];
    const next = certs[index + 1];
    if (child.issuerCanonical === next.subjectCanonical) continue;
    const later = certs.findIndex(
      (candidate, idx) => idx > index && candidate.subjectCanonical === child.issuerCanonical,
    );
    const message =
      later >= 0
        ? `Certificate at position ${index + 1} (${child.info.subject}) is issued by "${child.info.issuer}", which appears later at position ${later + 1}; reorder the chain so each issuer follows its certificate.`
        : `Certificate at position ${index + 1} (${child.info.subject}) is not issued by the next certificate in the chain (next subject: ${next.info.subject}).`;
    mismatches.push({ index, message, later });
  }
  const roots: number[] = [];
  if (certs.length > 1) {
    certs.forEach((cert, index) => {
      if (cert.info.isRoot) roots.push(index);
    });
  }
  const info: ChainInfo = {
    length: certs.length,
    leafIndex,
    ordered: leafIndex === 0 && mismatches.length === 0,
    issuerChainOk: mismatches.length === 0,
    rootsBundled: roots.length,
    subjects: certs.map((cert) => cert.info.subject),
  };
  return { info, leafIndex, mismatches, roots };
}

export function auditPem(raw: string, options: AuditOptions = {}): Report {
  const now = options.now ?? Date.now();
  const expiryDays =
    typeof options.expiryDays === 'number' && Number.isFinite(options.expiryDays) && options.expiryDays > 0
      ? Math.min(3650, options.expiryDays)
      : 30;
  const filename =
    typeof options.filename === 'string' && options.filename.trim()
      ? options.filename.trim().slice(0, 120)
      : 'bundle.pem';
  const scan = scanPem(raw, { now });
  const findings: Finding[] = [];
  const errors = [...scan.errors];
  const push = (
    rule: RuleId,
    message: string,
    target: Finding['target'],
    location: string,
    line: number,
  ): void => {
    findings.push({
      rule,
      ruleId: rule,
      severity: rules[rule].severity,
      title: rules[rule].title,
      message,
      target,
      location,
      file: filename,
      line: Math.max(1, line),
      fix: rules[rule].fixCommand,
    });
  };

  for (const key of scan.privateKeys) {
    push(
      'CL001',
      `PEM private key block (${key.type}) is included in the bundle; remove it, rotate the key, and load it only from a secret manager.`,
      'private-key',
      `private-key[${key.index}]`,
      key.line,
    );
  }

  let chain: ChainInfo | null = null;
  const certs = scan.certificates;
  if (certs.length) {
    const analysis = analyzeChain(certs);
    chain = analysis.info;
    if (analysis.leafIndex > 0) {
      const leaf = certs[analysis.leafIndex];
      push(
        'CL010',
        `Leaf certificate (${leaf.info.subject}) is at position ${analysis.leafIndex + 1}; the leaf must be first in the TLS chain, followed by intermediates.`,
        'chain',
        `chain[${analysis.leafIndex}]`,
        leaf.info.line,
      );
    }
    for (const mismatch of analysis.mismatches) {
      const cert = certs[mismatch.index];
      push('CL010', mismatch.message, 'chain', `chain[${mismatch.index}]`, cert.info.line);
    }
    for (const rootIndex of analysis.roots) {
      const root = certs[rootIndex];
      push(
        'CL011',
        `Root CA certificate (${root.info.subject}) is bundled in the TLS chain; send only the leaf and intermediate certificates.`,
        'chain',
        `chain[${rootIndex}]`,
        root.info.line,
      );
    }

    const leaf = certs[analysis.leafIndex];
    const leafInfo = leaf.info;
    if (leafInfo.selfSigned) {
      push(
        'CL009',
        `Leaf certificate (${leafInfo.subject}) is self-signed; clients will not trust it unless it is installed as a private root.`,
        'certificate',
        `cert[${analysis.leafIndex}]`,
        leafInfo.line,
      );
    }
    if (leafInfo.isCA) {
      push(
        'CL013',
        `Leaf certificate (${leafInfo.subject}) has BasicConstraints CA:TRUE; end-entity TLS certificates must set CA:FALSE.`,
        'certificate',
        `cert[${analysis.leafIndex}]`,
        leafInfo.line,
      );
    }
    if (leafInfo.san.length === 0) {
      push(
        'CL007',
        leafInfo.hasSanExtension
          ? `Certificate subjectAltName extension contains no DNS names; add DNS SAN entries for every hostname served.`
          : `Certificate has no subjectAltName (SAN) extension; modern browsers ignore CN-only certificates.`,
        'certificate',
        `cert[${analysis.leafIndex}]`,
        leafInfo.line,
      );
    }
    const sanLower = new Set(leafInfo.san.map((name) => name.toLowerCase()));
    const reportedWildcards = new Set<string>();
    for (const rawName of leafInfo.san) {
      const name = rawName.toLowerCase();
      if (!name.includes('*') || reportedWildcards.has(name)) continue;
      reportedWildcards.add(name);
      const labels = name.split('.');
      const starLabels = labels.filter((label) => label.includes('*'));
      if (starLabels.length > 1 || starLabels.some((label) => label !== '*') || labels[0] !== '*') {
        push(
          'CL008',
          `Wildcard SAN "${rawName}" is invalid: only a single left-most "*" label is honored (multi-level or partial wildcards such as *.*.example.com are rejected).`,
          'certificate',
          `cert[${analysis.leafIndex}]`,
          leafInfo.line,
        );
        continue;
      }
      const apex = labels.slice(1).join('.');
      if (apex.split('.').filter(Boolean).length < 2) {
        push(
          'CL008',
          `Wildcard SAN "${rawName}" targets an apex or TLD-level domain; request a certificate for a specific registered domain instead.`,
          'certificate',
          `cert[${analysis.leafIndex}]`,
          leafInfo.line,
        );
      } else if (!sanLower.has(apex)) {
        push(
          'CL008',
          `Wildcard SAN "${rawName}" does not cover the apex domain "${apex}"; add "${apex}" as an explicit SAN if the apex is served.`,
          'certificate',
          `cert[${analysis.leafIndex}]`,
          leafInfo.line,
        );
      }
    }
    if (!leafInfo.eku.includes('serverAuth')) {
      push(
        'CL012',
        leafInfo.eku.length === 0
          ? `Leaf certificate has no Extended Key Usage extension with serverAuth; restrict EKU to serverAuth for TLS servers.`
          : `Leaf certificate Extended Key Usage (${leafInfo.eku.join(', ')}) does not include serverAuth; add id-kp-serverAuth.`,
        'certificate',
        `cert[${analysis.leafIndex}]`,
        leafInfo.line,
      );
    }
    if (!leafInfo.isCA) {
      const validityMs = leafInfo.notAfterMs - leafInfo.notBeforeMs;
      if (validityMs > MAX_PUBLIC_VALIDITY_DAYS * DAY_MS) {
        push(
          'CL004',
          `Certificate validity is ${leafInfo.validityDays} days (${leafInfo.notBefore.slice(0, 10)} to ${leafInfo.notAfter.slice(0, 10)}); CA/B Forum rules limit public TLS leaf certificates to 398 days.`,
          'certificate',
          `cert[${analysis.leafIndex}]`,
          leafInfo.line,
        );
      }
    }
  }

  for (const cert of certs) {
    const info = cert.info;
    const location = `cert[${info.index}]`;
    if (info.notAfterMs < now) {
      const overdue = Math.max(1, Math.ceil((now - info.notAfterMs) / DAY_MS));
      push(
        'CL002',
        `Certificate (${info.subject}) expired on ${info.notAfter.slice(0, 10)} (${overdue} day${overdue === 1 ? '' : 's'} ago).`,
        'certificate',
        location,
        info.line,
      );
    } else if (info.notAfterMs - now < expiryDays * DAY_MS) {
      const remaining = Math.max(0, Math.floor((info.notAfterMs - now) / DAY_MS));
      push(
        'CL003',
        `Certificate (${info.subject}) expires in ${remaining} day${remaining === 1 ? '' : 's'} on ${info.notAfter.slice(0, 10)} (threshold ${expiryDays} days); renew and redeploy it now.`,
        'certificate',
        location,
        info.line,
      );
    }
    if (info.keyAlgorithm === 'RSA' && info.keyBits < 2048) {
      push(
        'CL005',
        `Certificate (${info.subject}) uses a ${info.keyBits}-bit RSA key; rotate to at least 2048 bits (prefer 3072).`,
        'certificate',
        location,
        info.line,
      );
    }
    if (weakSignature(info.signatureAlgorithm, info.signatureOid)) {
      push(
        'CL006',
        `Certificate (${info.subject}) is signed with deprecated algorithm ${info.signatureAlgorithm}; reissue with SHA-256 or stronger.`,
        'certificate',
        location,
        info.line,
      );
    }
  }

  for (const csr of scan.csrs) {
    const info = csr.info;
    const location = `csr[${info.index}]`;
    if (info.san.length === 0) {
      push(
        'CL014',
        info.hasSanExtension
          ? `CSR for ${info.subject || '(empty subject)'} has a subjectAltName extension without DNS entries; add DNS SAN values before issuance.`
          : `CSR for ${info.subject || '(empty subject)'} is missing a subjectAltName (SAN) extension; CN-only certificates are rejected by browsers.`,
        'csr',
        location,
        info.line,
      );
    }
    if (info.keyAlgorithm === 'RSA' && info.keyBits < 2048) {
      push(
        'CL014',
        `CSR for ${info.subject || '(empty subject)'} uses a weak ${info.keyBits}-bit RSA key; generate at least 2048 bits (prefer 3072) or P-256.`,
        'csr',
        location,
        info.line,
      );
    }
    if (weakSignature(info.signatureAlgorithm, info.signatureOid)) {
      push(
        'CL014',
        `CSR for ${info.subject || '(empty subject)'} is signed with deprecated algorithm ${info.signatureAlgorithm}; regenerate with SHA-256 or stronger.`,
        'csr',
        location,
        info.line,
      );
    }
  }

  if (!scan.certificates.length && !scan.csrs.length && !scan.privateKeys.length && errors.length === 0)
    errors.push('No PEM certificate, CSR or private key blocks found');

  const byRule: Partial<Record<RuleId, number>> = {};
  for (const finding of findings) byRule[finding.rule] = (byRule[finding.rule] ?? 0) + 1;
  const uniqueRules = [...new Set(findings.map((finding) => finding.rule))].sort() as RuleId[];
  const fixes: { rule: RuleId; title: string; command: string }[] = [];
  for (const rule of uniqueRules) fixes.push({ rule, title: rules[rule].title, command: rules[rule].fixCommand });

  return {
    product: 'certlint',
    version: '1.0.0',
    filename,
    generatedAt: new Date(now).toISOString(),
    findings,
    byRule,
    summary: {
      total: findings.length,
      critical: findings.filter((finding) => finding.severity === 'critical').length,
      high: findings.filter((finding) => finding.severity === 'high').length,
      medium: findings.filter((finding) => finding.severity === 'medium').length,
      low: findings.filter((finding) => finding.severity === 'low').length,
      rules: uniqueRules,
    },
    scanned: {
      certificates: scan.certificates.length,
      csrs: scan.csrs.length,
      privateKeys: scan.privateKeys.length,
      chain: scan.certificates.length > 1,
    },
    certificates: scan.certificates.map((cert) => cert.info),
    csrs: scan.csrs.map((csr) => csr.info),
    privateKeys: scan.privateKeys,
    chain,
    fixes,
    errors,
  };
}

export const auditRaw = auditPem;
