import http2 from 'node:http2';
import tls from 'node:tls';
import { canonicalSni, sleep, uuid } from './util.js';

export class LoadGenerator {
  constructor({ port, caPem, concurrency = 32, seed = 1 }) {
    this.port = port;
    this.caPem = caPem;
    this.concurrency = concurrency;
    this.seed = seed;
    this.sessions = new Map();
    this.connecting = new Map();
    this.results = [];
    this.clientHandshakes = [];
    this.sessionReconnects = 0;
    this.closed = false;
  }

  async #createSession(sni) {
    const session = http2.connect(`https://127.0.0.1:${this.port}`, {
      servername: sni,
      ca: this.caPem,
      rejectUnauthorized: true,
      minVersion: 'TLSv1.2',
      ALPNProtocols: ['h2'],
      checkServerIdentity: (hostname, certificate) => tls.checkServerIdentity(sni, certificate),
      settings: { maxConcurrentStreams: 1024 },
    });

    const socket = session.socket;
    socket?.on?.('secureConnect', () => {
      this.clientHandshakes.push({
        sni,
        alpn: socket.alpnProtocol,
        protocol: socket.getProtocol?.() || null,
        localPort: socket.localPort,
        remotePort: socket.remotePort,
        fingerprint: socket.getPeerX509Certificate?.()?.fingerprint256 || null,
      });
    });

    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`Client session timeout for ${sni}`)), 5000);
      session.once('connect', () => {
        clearTimeout(timer);
        resolve();
      });
      session.once('error', (error) => {
        clearTimeout(timer);
        reject(error);
      });
    });

    session.on('error', () => {
      this.#invalidate(sni, session);
    });
    session.on('close', () => {
      this.#invalidate(sni, session);
    });
    return session;
  }

  #invalidate(sni, session) {
    const current = this.sessions.get(sni);
    if (current?.session === session) {
      this.sessions.delete(sni);
      this.sessionReconnects += 1;
    }
  }

  async #createSessionWithRetry(sni) {
    let lastError = null;
    for (let attempt = 0; attempt < 12; attempt += 1) {
      try {
        return await this.#createSession(sni);
      } catch (error) {
        lastError = error;
        const retryable = ['ECONNREFUSED', 'EADDRINUSE', 'ENETUNREACH', 'EHOSTUNREACH', 'ETIMEDOUT', 'ECONNRESET'].includes(error.code)
          || /timeout|refused|reset|closed/i.test(error.message || '');
        if (!retryable || this.closed) throw error;
        const delayMs = Math.min(500, 12 * (2 ** attempt)) + Math.random() * 20;
        await new Promise((resolve) => setTimeout(resolve, delayMs));
      }
    }
    throw lastError;
  }

  async getSession(sni) {
    const existing = this.sessions.get(sni);
    if (existing?.session && !existing.session.destroyed && !existing.session.closed) {
      return existing.session;
    }
    const inFlight = this.connecting.get(sni);
    if (inFlight) return inFlight;
    const promise = this.#createSessionWithRetry(sni)
      .then((session) => {
        this.sessions.set(sni, { session, createdAt: performance.now() });
        return session;
      })
      .finally(() => this.connecting.delete(sni));
    this.connecting.set(sni, promise);
    return promise;
  }

  async close() {
    this.closed = true;
    for (const entry of this.sessions.values()) {
      try { entry.session.close(); } catch { /* ignore */ }
    }
    this.sessions.clear();
  }

  static createJobs({ requests, tenants, seed = 1, chunks = 6, delayMs = 8, padBytes = 64 }) {
    let state = seed >>> 0;
    const random = () => {
      state = (state + 0x6D2B79F5) >>> 0;
      let t = state;
      t = Math.imul(t ^ (t >>> 15), t | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    return Array.from({ length: requests }, (_, index) => {
      const tenant = tenants[Math.floor(random() * tenants.length)];
      const nonce = `n-${seed}-${index}-${uuid().slice(0, 8)}`;
      return {
        jobId: `job-${index}-${uuid().slice(0, 8)}`,
        requestId: `req-${seed}-${index}-${uuid().slice(0, 8)}`,
        sni: tenant.sni,
        tenantId: tenant.tenantId,
        nonce,
        chunks: Math.max(1, chunks + Math.floor(random() * 4) - 1),
        delayMs: Math.max(0, delayMs + Math.floor(random() * 18) - 9),
        padBytes,
      };
    });
  }

  async #executeOnce(job) {
    const sni = canonicalSni(job.sni);
    const session = await this.getSession(sni);
    const started = performance.now();
    const path = `/stream?nonce=${encodeURIComponent(job.nonce)}&chunks=${job.chunks}&delayMs=${job.delayMs}&padBytes=${job.padBytes}`;
    const request = session.request({
      ':method': 'GET',
      ':path': path,
      'x-request-id': job.requestId,
      'x-tenant-id': job.tenantId,
      'x-job-id': job.jobId,
    });

    const chunks = [];
    const responseHeaders = {};
    let streamError = null;
    request.on('response', (headers) => {
      for (const [key, value] of Object.entries(headers)) responseHeaders[key] = Array.isArray(value) ? value.join(',') : String(value);
    });
    request.on('data', (chunk) => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
    request.on('error', (error) => { streamError = error; });

    await new Promise((resolve) => {
      request.on('end', resolve);
      request.on('error', resolve);
      request.end();
    });
    const durationMs = Number((performance.now() - started).toFixed(3));
    const body = Buffer.concat(chunks);

    if (streamError) {
      return {
        jobId: job.jobId, requestId: job.requestId, sni, tenantId: job.tenantId,
        ok: false, complete: false, status: responseHeaders[':status'] ? Number(responseHeaders[':status']) : 0,
        durationMs, bytes: body.length, error: streamError.message, code: streamError.code,
        attempts: 1, responseHeaders,
      };
    }

    const status = Number(responseHeaders[':status'] || 0);
    if (status !== 200) {
      return {
        jobId: job.jobId, requestId: job.requestId, sni, tenantId: job.tenantId,
        ok: false, complete: false, status, durationMs, bytes: body.length,
        error: `HTTP_${status}`, responseHeaders,
      };
    }

    const lines = body.toString('utf8').split('\n').filter((line) => line.trim().length > 0);
    const payloads = [];
    try {
      for (const line of lines) payloads.push(JSON.parse(line));
    } catch (error) {
      return {
        jobId: job.jobId, requestId: job.requestId, sni, tenantId: job.tenantId,
        ok: false, complete: false, status, durationMs, bytes: body.length,
        error: `JSON_PARSE_FAILED:${error.message}`, responseHeaders, bodyPreview: body.toString('utf8').slice(0, 300),
      };
    }

    const validationErrors = [];
    if (payloads.length !== job.chunks) validationErrors.push(`chunk count ${payloads.length} != ${job.chunks}`);
    for (let index = 0; index < job.chunks; index += 1) {
      const payload = payloads[index];
      if (!payload) {
        validationErrors.push(`missing chunk ${index}`);
        continue;
      }
      if (payload.seq !== index) validationErrors.push(`seq ${payload.seq} != ${index}`);
      if (payload.nonce !== job.nonce) validationErrors.push(`nonce mismatch at ${index}`);
      if (payload.requestId !== job.requestId) validationErrors.push(`requestId mismatch at ${index}`);
      if (payload.tenantId !== job.tenantId) validationErrors.push(`tenant mismatch at ${index}`);
      if (payload.sni !== sni) validationErrors.push(`upstream SNI mismatch ${payload.sni} != ${sni}`);
    }
    const first = payloads[0] || {};
    const markerFields = ['clusterId', 'instanceId', 'connectionId', 'certId', 'certFingerprint', 'sni'];
    for (const field of markerFields) {
      if (payloads.some((payload) => payload[field] !== first[field])) {
        validationErrors.push(`marker field ${field} inconsistent across chunks`);
      }
    }
    const headerChecks = [
      ['x-upstream-cluster-id', first.clusterId],
      ['x-upstream-instance-id', first.instanceId],
      ['x-upstream-connection-id', first.connectionId],
      ['x-upstream-cert-id', first.certId],
      ['x-upstream-cert-fingerprint', first.certFingerprint],
      ['x-gateway-sni', sni],
      ['x-gateway-cluster-id', first.gatewayClusterId || first.clusterId],
      ['x-gateway-cert-id', first.gatewayCertId || first.certId],
    ];
    for (const [headerName, expected] of headerChecks) {
      if (responseHeaders[headerName] !== expected) {
        validationErrors.push(`header ${headerName}=${responseHeaders[headerName]} expected ${expected}`);
      }
    }
    if (responseHeaders['x-gateway-cert-fingerprint'] && responseHeaders['x-gateway-cert-fingerprint'] !== first.certFingerprint) {
      validationErrors.push('gateway/upstream fingerprint mismatch');
    }

    return {
      jobId: job.jobId,
      requestId: job.requestId,
      sni,
      tenantId: job.tenantId,
      ok: validationErrors.length === 0,
      complete: validationErrors.length === 0 && payloads.length === job.chunks,
      status,
      durationMs,
      bytes: body.length,
      chunks: payloads.length,
      validationErrors,
      markers: {
        clusterId: first.clusterId,
        instanceId: first.instanceId,
        upstreamConnectionId: first.connectionId,
        certId: first.certId,
        certFingerprint: first.certFingerprint,
        sni: first.sni,
        gatewayConnectionId: responseHeaders['x-gateway-conn-id'] || null,
        gatewayRouteRevision: responseHeaders['x-gateway-route-revision'] || first.gatewayRouteRevision || null,
        gatewayReused: responseHeaders['x-gateway-reused'] === 'true',
      },
      responseHeaders,
    };
  }

  async executeJob(job) {
    let lastResult = null;
    const maxAttempts = 6;
    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      try {
        const result = await this.#executeOnce(job);
        result.attempts = attempt;
        if (result.ok || attempt === maxAttempts) return result;
        const transient = result.status === 0
          || [429, 502, 503, 504].includes(result.status)
          || /ECONN|REFUSED|RESET|TIMEOUT|closed|stream error/i.test(`${result.code || ''} ${result.error || ''}`);
        if (!transient) return result;
        if (result.status === 0 || /closed|stream error/i.test(result.error || '')) {
          this.sessions.delete(job.sni);
        }
        lastResult = result;
        await sleep(Math.min(400, 25 * (2 ** (attempt - 1))) + Math.random() * 25);
      } catch (error) {
        lastResult = {
          jobId: job.jobId, requestId: job.requestId, sni: job.sni, tenantId: job.tenantId,
          ok: false, complete: false, status: 0, durationMs: 0, bytes: 0,
          error: error.message, code: error.code, attempts: attempt,
        };
        this.sessions.delete(job.sni);
        if (attempt === maxAttempts) break;
        await sleep(Math.min(400, 25 * (2 ** (attempt - 1))) + Math.random() * 25);
      }
    }
    return lastResult || { ok: false, complete: false, error: 'UNKNOWN_LOAD_FAILURE' };
  }

  async run(jobs) {
    let nextIndex = 0;
    const worker = async () => {
      while (nextIndex < jobs.length && !this.closed) {
        const job = jobs[nextIndex++];
        const result = await this.executeJob(job);
        this.results.push(result);
      }
    };
    await Promise.all(Array.from({ length: this.concurrency }, () => worker()));
    return this.results;
  }
}
