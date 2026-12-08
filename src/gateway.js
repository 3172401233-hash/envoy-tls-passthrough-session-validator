import http2 from 'node:http2';
import tls from 'node:tls';
import { canonicalSni, sleep, uuid } from './util.js';

export class Gateway {
  constructor({
    config,
    certMaterials,
    telemetry,
    caPem,
    host = '127.0.0.1',
    port = 0,
    poolLimits = {},
    requestTimeoutMs = 20000,
    retryIdempotent = true,
  }) {
    this.config = config;
    this.certMaterials = certMaterials;
    this.telemetry = telemetry;
    this.caPem = caPem;
    this.host = host;
    this.port = port;
    this.poolLimits = poolLimits;
    this.requestTimeoutMs = requestTimeoutMs;
    this.retryIdempotent = retryIdempotent;
    this.server = null;
    this.pool = null;
    this.certContexts = new Map();
    this.downstreamSessions = new Set();
    this.frontTlsSequence = 0;
    this.activeClientStreams = 0;
    this.closing = false;
  }

  async start({ port = this.port } = {}) {
    this.port = port;
    const defaultMaterial = [...this.certMaterials.values()][0];
    if (!defaultMaterial) throw new Error('Gateway requires at least one certificate material');

    this.server = http2.createSecureServer({
      host: this.host,
      ALPNProtocols: ['h2'],
      settings: {
        maxConcurrentStreams: 1024,
        maxHeaderListSize: 32 * 1024,
      },
      cert: defaultMaterial.pem,
      key: defaultMaterial.key,
      SNICallback: (servername, callback) => this.#onDownstreamSni(servername, callback),
    });

    this.server.on('stream', (stream, headers) => {
      this.#handleStream(stream, headers).catch((error) => {
        this.telemetry.addViolation('GATEWAY_HANDLER_THREW', { error: error.message, stack: error.stack });
      });
    });
    this.server.on('session', (session) => {
      this.downstreamSessions.add(session);
      session.on('close', () => this.downstreamSessions.delete(session));
      session.on('error', () => this.downstreamSessions.delete(session));
    });
    this.server.on('secureConnection', (socket) => this.#recordFrontHandshake(socket));
    this.server.on('error', (error) => {
      this.telemetry.event('gateway.server-error', { error: error.message, code: error.code });
    });

    await new Promise((resolve, reject) => {
      const onError = (error) => reject(error);
      this.server.once('error', onError);
      this.server.listen(this.port, this.host, () => {
        this.server.removeListener('error', onError);
        this.port = this.server.address().port;
        resolve();
      });
    });

    const { IdentityPool } = await import('./pool.js');
    this.pool = new IdentityPool({
      config: this.config,
      telemetry: this.telemetry,
      caPem: this.caPem,
      limits: this.poolLimits,
    });
    this.telemetry.event('gateway.started', {
      host: this.host,
      port: this.port,
      certCount: this.certMaterials.size,
      poolLimits: this.poolLimits,
    });
    return this;
  }

  #downstreamContext(material) {
    const cacheKey = `${material.id}:${material.fingerprintSha256}`;
    let context = this.certContexts.get(cacheKey);
    if (!context) {
      context = tls.createSecureContext({ cert: material.pem, key: material.key });
      this.certContexts.set(cacheKey, context);
    }
    return context;
  }

  #onDownstreamSni(servername, callback) {
    try {
      const { route } = this.config.resolveRoute(servername);
      const material = this.certMaterials.get(route.certificateId);
      if (!material) {
        callback(new Error(`No gateway certificate material for ${route.certificateId}`));
        return;
      }
      callback(null, this.#downstreamContext(material));
    } catch (error) {
      callback(error);
    }
  }

  #recordFrontHandshake(socket) {
    const connectionId = `gateway-front-tls-${++this.frontTlsSequence}`;
    socket.gatewayFrontConnectionId = connectionId;
    const localCertificate = socket.getCertificate?.();
    const fingerprint = localCertificate?.fingerprint256
      ? `sha256:${String(localCertificate.fingerprint256).toLowerCase().replace(/^sha256:/, '').replace(/[^0-9a-f]/g, '')}`
      : null;
    const record = {
      side: 'downstream-server',
      connectionId,
      servername: socket.servername || null,
      alpn: socket.alpnProtocol || null,
      fingerprint,
      localPort: socket.localPort,
      remotePort: socket.remotePort,
      protocol: socket.getProtocol?.() || null,
    };
    this.telemetry.recordClientHandshake(record);
    this.telemetry.event('gateway.front-tls-connected', record);
  }

  async restart({ drainWaitMs = 2500 } = {}) {
    const port = this.port;
    this.telemetry.event('gateway.restart-start', { port });
    await this.close({ drainWaitMs, reason: 'proxy-restart' });
    this.closing = false;
    await this.start({ port });
    this.telemetry.event('gateway.restart-complete', { port: this.port });
    return this;
  }

  async close({ drainWaitMs = 2000, reason = 'shutdown' } = {}) {
    this.closing = true;
    this.telemetry.event('gateway.close-start', { reason, port: this.port });

    const server = this.server;
    const serverClosed = new Promise((resolve) => {
      server?.once?.('close', resolve);
    });
    if (this.server) {
      try { this.server.close(); } catch { /* already closing */ }
      for (const session of this.downstreamSessions) {
        try { session.goaway(http2.constants.NGHTTP2_NO_ERROR); } catch { /* closed */ }
      }
    }

    const deadline = performance.now() + drainWaitMs;
    while (this.activeClientStreams > 0 && performance.now() < deadline) {
      await sleep(10);
    }

    if (this.pool) {
      await this.pool.close({ drainWaitMs: Math.max(0, drainWaitMs - 200) });
      this.pool = null;
    }

    for (const session of [...this.downstreamSessions]) {
      try { session.close(); } catch { /* ignore */ }
    }
    if (this.server) {
      await Promise.race([serverClosed, sleep(1500)]);
      this.server = null;
    }
    this.downstreamSessions.clear();
    this.telemetry.event('gateway.close-complete', { reason });
  }

  #sendJsonError(clientStream, status, code, message, details = {}) {
    if (clientStream.destroyed || clientStream.headersSent) {
      try { clientStream.destroy(); } catch { /* ignore */ }
      return false;
    }
    clientStream.respond({
      ':status': status,
      'content-type': 'application/json',
      'x-gateway-error-code': code,
    });
    clientStream.end(JSON.stringify({ ok: false, error: code, message, ...details }));
    return true;
  }

  async #handleStream(clientStream, headers) {
    this.activeClientStreams += 1;
    const startedPerf = performance.now();
    const requestId = String(headers['x-request-id'] || uuid());
    const socket = clientStream.session?.socket;
    const authority = String(headers[':authority'] || socket?.servername || '');
    let sni;
    try {
      sni = canonicalSni(socket?.servername || authority);
    } catch (error) {
      this.#sendJsonError(clientStream, 400, 'INVALID_SNI', error.message);
      this.telemetry.recordRequest({
        requestId, ok: false, status: 400, error: error.code || 'INVALID_SNI',
        totalMs: Number((performance.now() - startedPerf).toFixed(3)),
        atPerf: Number((performance.now() - this.telemetry.startPerf).toFixed(3)),
      });
      this.activeClientStreams -= 1;
      return;
    }

    const method = String(headers[':method'] || 'GET').toUpperCase();
    const path = String(headers[':path'] || '/');
    const routingStart = performance.now();
    let initialIdentity;
    try {
      initialIdentity = this.config.resolveIdentity(sni);
    } catch (error) {
      const status = error.code === 'ROUTE_NOT_FOUND' ? 404 : 503;
      this.#sendJsonError(clientStream, status, error.code || 'CONFIG_ERROR', error.message);
      this.telemetry.recordRequest({
        requestId, sni, method, path, ok: false, status,
        error: error.code || error.message,
        routingMs: Number((performance.now() - routingStart).toFixed(4)),
        totalMs: Number((performance.now() - startedPerf).toFixed(3)),
        atPerf: Number((performance.now() - this.telemetry.startPerf).toFixed(3)),
      });
      this.activeClientStreams -= 1;
      return;
    }
    const routingMs = Number((performance.now() - routingStart).toFixed(4));

    const record = {
      requestId,
      sni,
      method,
      path,
      routingMs,
      attempts: 0,
      retries: 0,
      identity: null,
      connectionId: null,
      reused: false,
      status: null,
      ok: false,
      bytesOut: 0,
      error: null,
      acquireMs: null,
      upstreamMs: null,
      totalMs: null,
      atPerf: Number((performance.now() - this.telemetry.startPerf).toFixed(3)),
      gatewayFrontConnectionId: socket?.gatewayFrontConnectionId || null,
      downstreamAlpn: socket?.alpnProtocol || null,
    };

    const maxAttempts = method === 'GET' && this.retryIdempotent ? 3 : 1;
    let finalError = null;

    try {
      for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
        record.attempts = attempt;
        let identity = initialIdentity;
        if (attempt > 1) {
          record.retries += 1;
          await sleep(20 * (attempt - 1) + Math.random() * 25);
          identity = this.config.resolveIdentity(sni);
        }
        record.identity = identity;

        const acquireStart = performance.now();
        let lease;
        try {
          lease = await this.pool.acquire(identity);
        } catch (error) {
          record.acquireMs = Number((performance.now() - acquireStart).toFixed(4));
          finalError = error;
          record.error = error.code || error.message;
          if (attempt < maxAttempts) continue;
          this.#sendJsonError(clientStream, 503, error.code || 'POOL_ACQUIRE_FAILED', error.message);
          break;
        }
        record.acquireMs = Number((performance.now() - acquireStart).toFixed(4));
        record.connectionId = lease.connection.id;
        record.reused = lease.reused;
        this.telemetry.recordPoolEvent('lease', {
          requestId,
          attempt,
          connectionId: lease.connection.id,
          identityKey: identity.key,
          sni: identity.sni,
          tenantId: identity.tenantId,
          clusterId: identity.clusterId,
          routeRevision: identity.routeRevision,
          certificateId: identity.certificateId,
          reused: lease.reused,
        });

        const upstreamStart = performance.now();
        const dispatch = await this.#dispatch({
          clientStream,
          headers,
          method,
          path,
          identity,
          lease,
          requestId,
          canRetry: attempt < maxAttempts,
          record,
        });
        record.upstreamMs = Number((performance.now() - upstreamStart).toFixed(3));
        lease.release();

        if (dispatch.retry) {
          finalError = dispatch.error;
          record.error = dispatch.error?.message || dispatch.error?.code || 'RETRYABLE_UPSTREAM_FAILURE';
          continue;
        }
        record.status = dispatch.status;
        record.ok = dispatch.ok;
        record.bytesOut = dispatch.bytesOut || 0;
        record.error = dispatch.error ? (dispatch.error.code || dispatch.error.message) : null;
        if (dispatch.clientError) {
          this.#sendJsonError(clientStream, dispatch.status || 502, record.error || 'UPSTREAM_FAILURE', 'Upstream request failed');
        }
        break;
      }
    } catch (error) {
      finalError = error;
      record.error = error.code || error.message;
      this.#sendJsonError(clientStream, 500, 'GATEWAY_INTERNAL_ERROR', error.message);
    } finally {
      record.totalMs = Number((performance.now() - startedPerf).toFixed(3));
      this.telemetry.recordRequest(record);
      this.activeClientStreams -= 1;
    }
  }

  #dispatch({ clientStream, headers, method, path, identity, lease, requestId, canRetry, record }) {
    return new Promise((resolve) => {
      let settled = false;
      let upstreamRequest = null;
      let timeoutTimer = null;
      const finish = (result) => {
        if (settled) return;
        settled = true;
        if (timeoutTimer) clearTimeout(timeoutTimer);
        resolve(result);
      };

      try {
        const forwardHeaders = { ...headers };
        delete forwardHeaders[':authority'];
        delete forwardHeaders.host;
        forwardHeaders[':authority'] = identity.sni;
        forwardHeaders['x-request-id'] = requestId;
        forwardHeaders['x-tenant-id'] = identity.tenantId;
        forwardHeaders['x-cluster-id'] = identity.clusterId;
        forwardHeaders['x-route-revision'] = identity.routeRevision;
        forwardHeaders['x-cert-id'] = identity.certificateId;
        forwardHeaders['x-gateway-config-revision'] = String(identity.configRevision);

        upstreamRequest = lease.connection.session.request(forwardHeaders, {
          endStream: method === 'GET' || method === 'HEAD',
        });
        timeoutTimer = setTimeout(() => {
          upstreamRequest?.destroy(new Error('GATEWAY_UPSTREAM_TIMEOUT'));
        }, this.requestTimeoutMs);
        timeoutTimer.unref?.();

        let bytesOut = 0;
        let responseStatus = null;
        let responseHeaders = null;

        upstreamRequest.on('response', (upHeaders) => {
          responseHeaders = upHeaders;
          responseStatus = Number(upHeaders[':status'] || 502);
          const retryableStatus = responseStatus === 502 || responseStatus === 503 || responseStatus === 504;
          if (canRetry && retryableStatus) {
            try { upstreamRequest.destroy(); } catch { /* ignore */ }
            finish({ retry: true, status: responseStatus, error: new Error(`UPSTREAM_HTTP_${responseStatus}`), bytesOut });
            return;
          }

          if (clientStream.destroyed) {
            try { upstreamRequest.destroy(); } catch { /* ignore */ }
            finish({ ok: false, status: responseStatus, bytesOut, error: new Error('CLIENT_CLOSED') });
            return;
          }

          const outHeaders = { ...upHeaders };
          delete outHeaders[':status'];
          outHeaders['x-gateway-conn-id'] = lease.connection.id;
          outHeaders['x-gateway-identity-key'] = identity.key;
          outHeaders['x-gateway-sni'] = identity.sni;
          outHeaders['x-gateway-tenant-id'] = identity.tenantId;
          outHeaders['x-gateway-cluster-id'] = identity.clusterId;
          outHeaders['x-gateway-route-revision'] = identity.routeRevision;
          outHeaders['x-gateway-cert-id'] = identity.certificateId;
          outHeaders['x-gateway-cert-fingerprint'] = identity.fingerprintSha256;
          outHeaders['x-gateway-reused'] = String(lease.reused);
          clientStream.respond({ ':status': responseStatus, ...outHeaders });
          upstreamRequest.pipe(clientStream);
        });

        upstreamRequest.on('data', (chunk) => {
          bytesOut += chunk.length;
        });
        upstreamRequest.on('end', () => {
          finish({
            ok: responseStatus !== null && responseStatus < 400,
            status: responseStatus,
            bytesOut,
            error: responseStatus >= 400 ? new Error(`UPSTREAM_HTTP_${responseStatus}`) : null,
          });
        });
        upstreamRequest.on('error', (error) => {
          if (!clientStream.headersSent && canRetry) {
            finish({ retry: true, status: responseStatus || 0, bytesOut, error });
            return;
          }
          if (!clientStream.headersSent) {
            finish({ ok: false, status: 502, bytesOut, error, clientError: true });
          } else {
            try { clientStream.destroy(http2.constants.NGHTTP2_INTERNAL_ERROR); } catch { /* ignore */ }
            this.telemetry.silentTruncations += 0;
            finish({ ok: false, status: responseStatus || 0, bytesOut, error, headersSent: true });
          }
        });

        if (method !== 'GET' && method !== 'HEAD') {
          clientStream.on('error', () => {
            try { upstreamRequest?.destroy(); } catch { /* ignore */ }
          });
          clientStream.pipe(upstreamRequest, { end: true });
        } else {
          upstreamRequest.end();
        }

        clientStream.on('close', () => {
          if (!settled) {
            try { upstreamRequest?.destroy(); } catch { /* ignore */ }
            finish({ ok: false, status: responseStatus || 0, bytesOut, error: new Error('CLIENT_STREAM_CLOSED') });
          }
        });
      } catch (error) {
        finish({ retry: canRetry, ok: false, status: 500, error, clientError: !clientStream.headersSent });
      }
    });
  }
}
