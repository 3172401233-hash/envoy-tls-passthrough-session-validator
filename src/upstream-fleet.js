import http2 from 'node:http2';
import tls from 'node:tls';
import { EventEmitter } from 'node:events';
import { createHash } from 'node:crypto';
import { uuid, sleep } from './util.js';

const { NGHTTP2_NO_ERROR, NGHTTP2_REFUSED_STREAM, NGHTTP2_INTERNAL_ERROR } = http2.constants;

function jsonLine(value) {
  return `${JSON.stringify(value)}\n`;
}

export class UpstreamInstance extends EventEmitter {
  constructor({ clusterId, instanceId, certMaterial, telemetry, host = '127.0.0.1', fault = {} }) {
    super();
    this.clusterId = clusterId;
    this.instanceId = instanceId || `${clusterId}-${uuid().slice(0, 8)}`;
    this.host = host;
    this.certMaterial = certMaterial;
    this.telemetry = telemetry;
    this.fault = {
      http: null,
      handshakeReject: false,
      goaway: false,
      ...fault,
    };
    this.server = null;
    this.port = 0;
    this.sessions = new Set();
    this.tlsConnections = new Map();
    this.tlsSequence = 0;
    this.contextCache = new Map();
    this.certMaterials = new Map([[certMaterial.id, certMaterial]]);
    this.started = false;
    this.stopped = false;
  }

  get endpoint() {
    return `${this.host}:${this.port}`;
  }

  get currentCertId() {
    return this.certMaterial?.id || null;
  }

  #contextFor(material) {
    let context = this.contextCache.get(material.id);
    if (!context) {
      context = tls.createSecureContext({ cert: material.pem, key: material.key });
      this.contextCache.set(material.id, context);
    }
    return context;
  }

  async start() {
    if (this.started) return this;
    this.server = http2.createSecureServer({
      ALPNProtocols: ['h2'],
      settings: {
        maxConcurrentStreams: 1024,
        maxHeaderListSize: 32 * 1024,
        initialWindowSize: 64 * 1024,
      },
      cert: this.certMaterial.pem,
      key: this.certMaterial.key,
      SNICallback: (servername, callback) => this.#onSni(servername, callback),
    });

    this.server.on('secureConnection', (socket) => this.#onSecureConnection(socket));
    this.server.on('session', (session) => this.#onSession(session));
    this.server.on('stream', (stream, headers) => this.#onStream(stream, headers));
    this.server.on('error', (error) => {
      this.telemetry?.recordUpstreamEvent('server-error', {
        clusterId: this.clusterId,
        instanceId: this.instanceId,
        error: error.message,
        code: error.code,
      });
      this.emit('error', error);
    });

    await new Promise((resolve, reject) => {
      const onError = (error) => reject(error);
      this.server.once('error', onError);
      this.server.listen(0, this.host, () => {
        this.server.removeListener('error', onError);
        this.port = this.server.address().port;
        this.started = true;
        this.telemetry?.recordUpstreamEvent('started', {
          clusterId: this.clusterId,
          instanceId: this.instanceId,
          endpoint: this.endpoint,
          certId: this.certMaterial.id,
          fingerprint: this.certMaterial.fingerprintSha256,
          dnsNames: this.certMaterial.dnsNames,
        });
        resolve();
      });
    });
    return this;
  }

  #onSni(servername, callback) {
    try {
      const material = this.certMaterial;
      const context = this.#contextFor(material);
      callback(null, context);
    } catch (error) {
      callback(error);
    }
  }

  #onSecureConnection(socket) {
    const connectionId = `${this.instanceId}-tls-${++this.tlsSequence}`;
    socket.upstreamConnectionId = connectionId;
    if (this.fault.handshakeReject) {
      this.telemetry?.recordUpstreamEvent('handshake-rejected', {
        clusterId: this.clusterId,
        connectionId,
        servername: socket.servername,
        remotePort: socket.remotePort,
      });
      socket.destroy(new Error('UPSTREAM_HANDSHAKE_REJECTED'));
    }

    const localCertificate = socket.getCertificate?.();
    const localFingerprint = localCertificate?.fingerprint256
      ? `sha256:${String(localCertificate.fingerprint256).toLowerCase().replace(/^sha256:/, '').replace(/[^0-9a-f]/g, '')}`
      : null;
    const actualMaterial = localFingerprint
      ? [...this.certMaterials.values()].find((material) => material.fingerprintSha256 === localFingerprint)
      : null;
    const record = {
      clusterId: this.clusterId,
      instanceId: this.instanceId,
      connectionId,
      servername: socket.servername || null,
      alpn: socket.alpnProtocol || null,
      certId: actualMaterial?.id || this.certMaterial.id,
      fingerprint: localFingerprint || actualMaterial?.fingerprintSha256 || this.certMaterial.fingerprintSha256,
      localPort: socket.localPort,
      remotePort: socket.remotePort,
      authorized: socket.authorized !== false,
      protocol: socket.getProtocol?.() || null,
    };
    this.tlsConnections.set(connectionId, record);
    this.telemetry?.recordHandshake({ ...record, side: 'upstream-server' });
    this.telemetry?.recordUpstreamEvent('tls-connected', record);
    socket.on('close', () => {
      this.tlsConnections.delete(connectionId);
      this.telemetry?.recordUpstreamEvent('tls-closed', {
        clusterId: this.clusterId,
        connectionId,
        servername: socket.servername,
      });
    });
  }

  #onSession(session) {
    this.sessions.add(session);
    session.on('close', () => this.sessions.delete(session));
    session.on('goaway', (code) => {
      this.telemetry?.recordUpstreamEvent('received-goaway', {
        clusterId: this.clusterId,
        instanceId: this.instanceId,
        code,
      });
    });
  }

  rotateCertificate(material) {
    const previous = this.certMaterial;
    this.certMaterial = material;
    this.certMaterials.set(material.id, material);
    this.telemetry?.recordUpstreamEvent('certificate-rotated', {
      clusterId: this.clusterId,
      instanceId: this.instanceId,
      previousCertId: previous?.id,
      newCertId: material.id,
      previousFingerprint: previous?.fingerprintSha256,
      newFingerprint: material.fingerprintSha256,
      dnsNames: material.dnsNames,
    });
    return this;
  }

  setHttpFault(fault) {
    this.fault.http = fault || null;
    this.telemetry?.recordUpstreamEvent('http-fault', {
      clusterId: this.clusterId,
      instanceId: this.instanceId,
      fault: fault || null,
    });
  }

  setHandshakeReject(enabled) {
    this.fault.handshakeReject = Boolean(enabled);
  }

  sendGoAway(code = NGHTTP2_NO_ERROR) {
    let count = 0;
    for (const session of this.sessions) {
      try {
        session.goaway(code);
        count += 1;
      } catch (error) {
        this.telemetry?.recordUpstreamEvent('goaway-error', { error: error.message });
      }
    }
    this.telemetry?.recordUpstreamEvent('goaway-sent', {
      clusterId: this.clusterId,
      instanceId: this.instanceId,
      code,
      sessions: count,
    });
    return count;
  }

  async stopListening() {
    this.stopped = true;
    if (!this.server) return;
    await new Promise((resolve) => this.server.close(() => resolve()));
    this.telemetry?.recordUpstreamEvent('stopped-listening', {
      clusterId: this.clusterId,
      instanceId: this.instanceId,
      endpoint: this.endpoint,
    });
  }

  async close() {
    await this.stopListening().catch(() => {});
    for (const session of [...this.sessions]) {
      try { session.destroy(); } catch { /* already closed */ }
    }
    this.sessions.clear();
  }

  #faultActive() {
    const fault = this.fault.http;
    if (!fault) return null;
    if (fault.untilPerf && performance.now() > fault.untilPerf) return null;
    if (fault.probability !== undefined && Math.random() > fault.probability) return null;
    return fault;
  }

  #markerHeaders(socket, extra = {}) {
    const connectionRecord = socket?.upstreamConnectionId
      ? this.tlsConnections.get(socket.upstreamConnectionId)
      : null;
    return {
      'x-upstream-cluster-id': this.clusterId,
      'x-upstream-instance-id': this.instanceId,
      'x-upstream-connection-id': socket?.upstreamConnectionId || 'unknown',
      'x-upstream-cert-id': connectionRecord?.certId || this.certMaterial.id,
      'x-upstream-cert-fingerprint': connectionRecord?.fingerprint || this.certMaterial.fingerprintSha256,
      'x-upstream-sni': socket?.servername || '',
      'x-upstream-alpn': socket?.alpnProtocol || 'h2',
      ...extra,
    };
  }

  #onStream(stream, headers) {
    const socket = stream.session?.socket;
    const requestId = headers['x-request-id'] || uuid();
    const tenantId = headers['x-tenant-id'] || '';
    const requestedCluster = headers['x-cluster-id'] || '';
    const routeRevision = headers['x-route-revision'] || '';
    const certIdHeader = headers['x-cert-id'] || '';
    const url = new URL(headers[':path'] || '/', 'https://localhost');
    const pathname = url.pathname;
    const fault = this.#faultActive();

    stream.on('error', () => {});
    stream.on('close', () => {
      this.telemetry?.recordUpstreamEvent('stream-close', {
        clusterId: this.clusterId,
        requestId,
        path: pathname,
        destroyed: stream.destroyed,
      });
    });

    if (fault?.type === 'http-503') {
      stream.respond({
        ':status': 503,
        'content-type': 'application/json',
        ...this.#markerHeaders(socket),
      });
      stream.end(JSON.stringify({
        ok: false,
        error: 'UPSTREAM_REJECTED_503',
        requestId,
        clusterId: this.clusterId,
        instanceId: this.instanceId,
      }));
      this.telemetry?.recordUpstreamEvent('http-reject', {
        clusterId: this.clusterId, requestId, type: 'http-503', path: pathname,
      });
      return;
    }

    if (fault?.type === 'rst') {
      this.telemetry?.recordUpstreamEvent('rst-stream', {
        clusterId: this.clusterId, requestId, path: pathname,
      });
      stream.destroy(NGHTTP2_REFUSED_STREAM);
      return;
    }

    if (pathname === '/marker') {
      stream.respond({
        ':status': 200,
        'content-type': 'application/json',
        ...this.#markerHeaders(socket),
      });
      stream.end(JSON.stringify({
        ok: true,
        requestId,
        tenantId: String(tenantId),
        gatewayClusterId: String(requestedCluster),
        gatewayRouteRevision: String(routeRevision),
        gatewayCertId: String(certIdHeader),
        clusterId: this.clusterId,
        instanceId: this.instanceId,
        connectionId: socket?.upstreamConnectionId || null,
        certId: socket ? this.tlsConnections.get(socket.upstreamConnectionId)?.certId : this.certMaterial.id,
        certFingerprint: socket ? this.tlsConnections.get(socket.upstreamConnectionId)?.fingerprint : this.certMaterial.fingerprintSha256,
        sni: socket?.servername || null,
        alpn: socket?.alpnProtocol || null,
      }));
      return;
    }

    if (pathname === '/echo') {
      const chunks = [];
      stream.on('data', (chunk) => chunks.push(chunk));
      stream.on('end', () => {
        const body = Buffer.concat(chunks);
        stream.respond({
          ':status': 200,
          'content-type': 'application/json',
          ...this.#markerHeaders(socket),
        });
        stream.end(jsonLine({
          ok: true,
          requestId,
          clusterId: this.clusterId,
          instanceId: this.instanceId,
          connectionId: socket?.upstreamConnectionId || null,
          certId: this.#markerHeaders(socket)['x-upstream-cert-id'],
          bytes: body.length,
          echoSha256: createHash('sha256').update(body).digest('hex'),
          echo: body.toString('utf8').slice(0, 4096),
        }));
      });
      return;
    }

    if (pathname === '/stream') {
      const nonce = url.searchParams.get('nonce') || requestId;
      const chunkCount = Math.max(1, Math.min(64, Number(url.searchParams.get('chunks') || 8)));
      const delayMs = Math.max(0, Math.min(1000, Number(url.searchParams.get('delayMs') || 12)));
      const padBytes = Math.max(0, Math.min(4096, Number(url.searchParams.get('padBytes') || 96)));
      const marker = this.#markerHeaders(socket);
      stream.respond({
        ':status': 200,
        'content-type': 'application/x-ndjson',
        'x-stream-nonce': nonce,
        ...marker,
      });

      const sendChunk = async (sequence) => {
        if (stream.destroyed || stream.closed) return false;
        const payload = {
          seq: sequence,
          chunks: chunkCount,
          nonce,
          requestId,
          tenantId: String(tenantId),
          gatewayClusterId: String(requestedCluster),
          gatewayRouteRevision: String(routeRevision),
          gatewayCertId: String(certIdHeader),
          clusterId: this.clusterId,
          instanceId: this.instanceId,
          connectionId: socket?.upstreamConnectionId || null,
          certId: marker['x-upstream-cert-id'],
          certFingerprint: marker['x-upstream-cert-fingerprint'],
          sni: marker['x-upstream-sni'],
          data: 'x'.repeat(padBytes),
        };
        const buffer = Buffer.from(jsonLine(payload), 'utf8');
        if (!stream.write(buffer)) {
          await new Promise((resolve) => stream.once('drain', resolve));
        }
        if (delayMs > 0) await sleep(delayMs);
        return true;
      };

      (async () => {
        try {
          for (let sequence = 0; sequence < chunkCount; sequence += 1) {
            const shouldContinue = await sendChunk(sequence);
            if (!shouldContinue) return;
          }
          if (!stream.destroyed && !stream.closed) stream.end();
          this.telemetry?.recordUpstreamEvent('stream-completed', {
            clusterId: this.clusterId, requestId, nonce, chunks: chunkCount,
          });
        } catch (error) {
          this.telemetry?.recordUpstreamEvent('stream-error', {
            clusterId: this.clusterId, requestId, error: error.message,
          });
          if (!stream.destroyed) stream.destroy(NGHTTP2_INTERNAL_ERROR);
        }
      })();
      return;
    }

    stream.respond({ ':status': 404, 'content-type': 'application/json' });
    stream.end(JSON.stringify({ ok: false, error: 'NOT_FOUND', path: pathname }));
  }
}

export class UpstreamFleet {
  constructor({ telemetry }) {
    this.telemetry = telemetry;
    this.instances = new Map();
  }

  async createCluster({ clusterId, certMaterial, instanceId, host = '127.0.0.1', fault }) {
    if (this.instances.has(clusterId)) {
      throw new Error(`Cluster ${clusterId} already exists`);
    }
    const instance = new UpstreamInstance({ clusterId, instanceId, certMaterial, telemetry: this.telemetry, host, fault });
    await instance.start();
    this.instances.set(clusterId, instance);
    return { clusterId, endpoint: instance.endpoint, instanceId: instance.instanceId };
  }

  get(clusterId) {
    return this.instances.get(clusterId);
  }

  rotateCertificate(clusterId, material) {
    const instance = this.instances.get(clusterId);
    if (!instance) throw new Error(`Unknown cluster ${clusterId}`);
    return instance.rotateCertificate(material);
  }

  setHttpFault(clusterId, fault) {
    this.instances.get(clusterId)?.setHttpFault(fault);
  }

  setHandshakeReject(clusterId, enabled) {
    this.instances.get(clusterId)?.setHandshakeReject(enabled);
  }

  sendGoAway(clusterId) {
    return this.instances.get(clusterId)?.sendGoAway() ?? 0;
  }

  async stopCluster(clusterId) {
    await this.instances.get(clusterId)?.stopListening();
  }

  async close() {
    await Promise.all([...this.instances.values()].map((instance) => instance.close()));
    this.instances.clear();
  }
}
