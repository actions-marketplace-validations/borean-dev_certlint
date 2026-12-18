import { buildCertificatePem, buildCsrPem, buildSyntheticPrivateKeyPem, type CertificateSpec } from './build.ts';
import type { RuleId } from './rules.ts';

const DAY_MS = 86400000;

function daysFrom(now: number, days: number): Date {
  return new Date(now + days * DAY_MS);
}

function cleanLeafSpec(now: number, overrides: Partial<CertificateSpec> = {}): CertificateSpec {
  return {
    subject: 'CN=app.example.test,O=Example Test,C=US',
    issuer: 'CN=Example Test Intermediate CA,O=Example Test,C=US',
    serial: '1A2B3C4D',
    notBefore: daysFrom(now, -10),
    notAfter: daysFrom(now, 80),
    key: { algorithm: 'RSA', bits: 2048 },
    signatureAlgorithm: 'sha256WithRSAEncryption',
    san: ['app.example.test', 'www.app.example.test'],
    basicConstraints: { ca: false },
    keyUsage: ['digitalSignature', 'keyEncipherment'],
    eku: ['serverAuth'],
    ...overrides,
  };
}

function intermediateSpec(now: number, overrides: Partial<CertificateSpec> = {}): CertificateSpec {
  return {
    subject: 'CN=Example Test Intermediate CA,O=Example Test,C=US',
    issuer: 'CN=Example Test Root CA,O=Example Test,C=US',
    serial: '22334455',
    notBefore: daysFrom(now, -30),
    notAfter: daysFrom(now, 365),
    key: { algorithm: 'RSA', bits: 2048 },
    signatureAlgorithm: 'sha256WithRSAEncryption',
    basicConstraints: { ca: true, pathLen: 0 },
    keyUsage: ['keyCertSign', 'cRLSign'],
    ...overrides,
  };
}

function rootSpec(now: number, overrides: Partial<CertificateSpec> = {}): CertificateSpec {
  const subject = 'CN=Example Test Root CA,O=Example Test,C=US';
  return {
    subject,
    issuer: subject,
    serial: '33445566',
    notBefore: daysFrom(now, -365),
    notAfter: daysFrom(now, 3650),
    key: { algorithm: 'RSA', bits: 2048 },
    signatureAlgorithm: 'sha256WithRSAEncryption',
    basicConstraints: { ca: true },
    keyUsage: ['keyCertSign', 'cRLSign'],
    ...overrides,
  };
}

/** A leaf certificate that passes all 14 rules when audited alone. */
export function buildCleanLeafPem(now = Date.now()): string {
  return buildCertificatePem(cleanLeafSpec(now));
}

/** A valid leaf → intermediate chain (root excluded) that passes all 14 rules. */
export function buildCleanChainPem(now = Date.now()): string {
  const leaf = buildCertificatePem(cleanLeafSpec(now));
  const intermediate = buildCertificatePem(intermediateSpec(now));
  return `${leaf}${intermediate}`;
}

export interface DemoBundle {
  pem: string;
  filename: string;
}

/**
 * Broken production TLS chain + CSR demo:
 * reversed chain (root before leaf), 1024-bit RSA leaf key, missing SAN,
 * leaf expiring in 12 days, weak/SHA-1 CSR and an accidentally pasted private key block.
 */
export function buildDemoBundle(now = Date.now()): DemoBundle {
  const root = buildCertificatePem(rootSpec(now));
  const leaf = buildCertificatePem(
    cleanLeafSpec(now, {
      subject: 'CN=checkout.example.test,O=Example Corp,C=US',
      issuer: 'CN=Example Test Root CA,O=Example Test,C=US',
      serial: '4F5A6B7C',
      notBefore: daysFrom(now, -355),
      notAfter: daysFrom(now, 12),
      key: { algorithm: 'RSA', bits: 1024 },
      san: undefined,
      eku: ['serverAuth'],
    }),
  );
  const csr = buildCsrPem({
    subject: 'CN=api.example.test,O=Example Corp,C=US',
    key: { algorithm: 'RSA', bits: 1024 },
    signatureAlgorithm: 'sha1WithRSAEncryption',
  });
  const privateKey = buildSyntheticPrivateKeyPem('pkcs8');
  const pem = [
    '# Broken production fullchain.pem + CSR + accidentally pasted private key (synthetic demo)',
    '# Chain order is reversed: root CA first, leaf second.',
    root.trimEnd(),
    leaf.trimEnd(),
    csr.trimEnd(),
    privateKey.trimEnd(),
    '',
  ].join('\n');
  return { pem, filename: 'broken-production-demo.pem' };
}

export function ruleSamplePem(id: RuleId, now = Date.now()): string {
  switch (id) {
    case 'CL001':
      return `${buildCleanLeafPem(now)}${buildSyntheticPrivateKeyPem('pkcs8')}`;
    case 'CL002':
      return buildCertificatePem(
        cleanLeafSpec(now, {
          notBefore: daysFrom(now, -400),
          notAfter: daysFrom(now, -10),
        }),
      );
    case 'CL003':
      return buildCertificatePem(
        cleanLeafSpec(now, {
          notBefore: daysFrom(now, -70),
          notAfter: daysFrom(now, 10),
        }),
      );
    case 'CL004':
      return buildCertificatePem(
        cleanLeafSpec(now, {
          notBefore: daysFrom(now, -10),
          notAfter: daysFrom(now, 500),
        }),
      );
    case 'CL005':
      return buildCertificatePem(cleanLeafSpec(now, { key: { algorithm: 'RSA', bits: 1024 } }));
    case 'CL006':
      return buildCertificatePem(
        cleanLeafSpec(now, { signatureAlgorithm: 'sha1WithRSAEncryption' }),
      );
    case 'CL007': {
      const spec = cleanLeafSpec(now, { san: undefined });
      return buildCertificatePem(spec);
    }
    case 'CL008':
      return buildCertificatePem(cleanLeafSpec(now, { san: ['*.*.example.test'] }));
    case 'CL009': {
      const subject = 'CN=selfsigned.example.test,O=Example Test,C=US';
      return buildCertificatePem(
        cleanLeafSpec(now, {
          subject,
          issuer: subject,
          san: ['selfsigned.example.test'],
        }),
      );
    }
    case 'CL010':
      return buildCertificatePem(
        cleanLeafSpec(now, {
          subject: 'CN=wrong-issuer.example.test,O=Example Test,C=US',
          issuer: 'CN=Unrelated CA,O=Example Test,C=US',
          san: ['wrong-issuer.example.test'],
        }),
      ) + buildCertificatePem(intermediateSpec(now));
    case 'CL011':
      return buildCertificatePem(cleanLeafSpec(now, { issuer: rootSpec(now).subject })) +
        buildCertificatePem(rootSpec(now));
    case 'CL012':
      return buildCertificatePem(cleanLeafSpec(now, { eku: undefined }));
    case 'CL013':
      return buildCertificatePem(cleanLeafSpec(now, { basicConstraints: { ca: true } }));
    case 'CL014':
      return buildCsrPem({
        subject: 'CN=api.example.test,O=Example Test,C=US',
        key: { algorithm: 'RSA', bits: 1024 },
        signatureAlgorithm: 'sha1WithRSAEncryption',
      });
  }
}
