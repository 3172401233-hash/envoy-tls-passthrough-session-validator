import { execFile } from 'node:child_process';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { X509Certificate } from 'node:crypto';
import { fingerprintFromX509 } from './util.js';

const execFileAsync = (command, args, options) => new Promise((resolve, reject) => {
  execFile(command, args, options, (error, stdout, stderr) => {
    if (error) {
      error.stdout = stdout;
      error.stderr = stderr;
      reject(error);
      return;
    }
    resolve({ stdout, stderr });
  });
});

export class CertFactory {
  constructor(directory) {
    this.directory = directory;
    this.caPem = null;
    this.caFingerprint = null;
    this.issued = new Map();
  }

  static async create(directory) {
    const finalDirectory = directory ?? await mkdtemp(join(tmpdir(), 'sni-h2-pool-'));
    const factory = new CertFactory(finalDirectory);
    await factory.initializeCa();
    return factory;
  }

  async #openssl(args) {
    return execFileAsync('openssl', args, { cwd: this.directory, timeout: 15000 });
  }

  async initializeCa() {
    await this.#openssl([
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
      '-keyout', 'ca-key.pem', '-out', 'ca.pem',
      '-days', '30', '-sha256',
      '-subj', '/CN=Local SNI H2 Chaos Root CA',
    ]);
    this.caPem = await readFile(join(this.directory, 'ca.pem'), 'utf8');
    const ca = new X509Certificate(this.caPem);
    this.caFingerprint = fingerprintFromX509(ca);
    return this.caFingerprint;
  }

  async issueLeaf({ id, dnsNames, commonName = dnsNames[0], days = 2 }) {
    if (!id || !Array.isArray(dnsNames) || dnsNames.length === 0) {
      throw new Error('Certificate id and at least one DNS SAN are required');
    }
    const safeId = id.replace(/[^a-zA-Z0-9._-]/g, '_');
    const keyFile = `${safeId}.key.pem`;
    const csrFile = `${safeId}.csr.pem`;
    const requestConfig = `${safeId}.req.cnf`;
    const extensionFile = `${safeId}.ext.cnf`;
    const certFile = `${safeId}.cert.pem`;

    const requestConfigText = [
      '[req]',
      'distinguished_name = dn',
      'prompt = no',
      '',
      '[dn]',
      `CN = ${commonName}`,
      '',
    ].join('\n');
    const sanLines = dnsNames.map((name, index) => `DNS.${index + 1} = ${name}`).join('\n');
    const extensionText = [
      'basicConstraints = CA:FALSE',
      'keyUsage = digitalSignature, keyEncipherment',
      'extendedKeyUsage = serverAuth',
      `subjectAltName = ${dnsNames.map((name) => `DNS:${name}`).join(',')}`,
      '',
    ].join('\n');

    await writeFile(join(this.directory, requestConfig), requestConfigText);
    await writeFile(join(this.directory, extensionFile), extensionText);
    await this.#openssl([
      'req', '-new', '-newkey', 'rsa:2048', '-nodes',
      '-keyout', keyFile, '-out', csrFile,
      '-config', requestConfig,
    ]);
    await this.#openssl([
      'x509', '-req', '-in', csrFile,
      '-CA', 'ca.pem', '-CAkey', 'ca-key.pem', '-CAcreateserial',
      '-out', certFile, '-days', String(days), '-sha256',
      '-extfile', extensionFile,
    ]);

    const pem = await readFile(join(this.directory, certFile), 'utf8');
    const key = await readFile(join(this.directory, keyFile), 'utf8');
    const certificate = new X509Certificate(pem);
    const material = {
      id,
      certificateId: id,
      pem,
      key,
      caPem: this.caPem,
      dnsNames: [...dnsNames],
      commonName,
      fingerprintSha256: fingerprintFromX509(certificate),
      subjectAltName: certificate.subjectAltName,
      validFrom: certificate.validFrom,
      validTo: certificate.validTo,
    };
    this.issued.set(id, material);
    return material;
  }

  get(id) {
    return this.issued.get(id);
  }
}
