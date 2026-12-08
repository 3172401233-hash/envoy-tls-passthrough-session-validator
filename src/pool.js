import http2 from 'node:http2';
import tls from 'node:tls';
import {
  KeyedRateLimiter,
  Semaphore,
  TokenBucket,
  certificateCoversSni,
  fingerprintFromX509,
  normalizeFingerprint,
  sleep,
  uuid,
} from './util.js';

export class PoolError extends Error {
  constructor(code, message, details = {}) {
    super(message);
    this.name = 'PoolError';
    this.code = code;
    this.details = details;
  }
}

const DEFAULT_LIMITS = Object.freeze({
  maxConnectionsTotal: 48,
  maxConnectionsPerIdentity: 2,
  maxStreamsPerConnection: 128,
  maxWaitingRequests: 256,
  maxHandshakes: 8,
  reconnectPerKeyBurst: 3,
  reconnectPerKeyPerSecond: 12,
  reconnectGlobalBurst: 16,
  reconnectGlobalPerSecond: 48,
  connectTimeoutMs: 3000,
  drainTimeoutMs: 12000,
});

function dnsNamesFromX509(certificate) {
  const names = [];
  const san = certificate?.subjectAltName || '';
  for (const part of san.split(',')) {
    const match = /DNS:(.+)$/i.exec(part.trim());
    if (match) names.push(match[1]);
  }
  if (!names.length && certificate?.subject) {
    const match = /CN=([^,\s]+)/i.exec(certificate.subject);
    if (match) names.push(match[1]);
  }
  return names;
}

export class IdentityPool {
  #onConfigUpdate;

  constructor({ config, telemetry, caPem, limits = {} }) {
    this.config = config;
    this.telemetry = telemetry;
    this.caPem = caPem;
    this.limits = { ...DEFAULT_LIMITS, ...limits };
    this.connectionsByKey = new Map();
    this.byId = new Map();
    this.connecting = new Map();
    this.capacityWaiters = new Map();
    this.handshakeSemaphore = new Semaphore(this.limits.maxHandshakes);
    this.keyReconnectLimiter = new KeyedRateLimiter({
      capacity: this.limits.reconnectPerKeyBurst,
      refillPerSecond: this.limits.reconnectPerKeyPerSecond,
    });
    this.globalReconnectLimiter = new TokenBucket(
      this.limits.reconnectGlobalBurst,
      this.limits.reconnectGlobalPerSecond,
    );
    this.pendingAcquires = 0;
    this.activeStreamsTotal = 0;
    this.closed = false;
    this.#onConfigUpdate = this.#handleConfigUpdate.bind(this);
    this.config.on('update', this.#onConfigUpdate);
  }

  get stats() {
    return {
      connections: this.byId.size,
      connecting: this.connecting.size,
      pendingAcquires: this.pendingAcquires,
      activeStreams: this.activeStreamsTotal,
      keys: this.connectionsByKey.size,
      limits: { ...this.limits },
    };
  }

  async acquire(identity) {
    if (this.closed) throw new PoolError('POOL_CLOSED', 'Connection pool is closed');
    if (this.pendingAcquires >= this.limits.maxWaitingRequests) {
      throw new PoolError('POOL_WAIT_LIMIT', `Waiting request limit ${this.limits.maxWaitingRequests} reached`, {
        waiting: this.pendingAcquires,
      });
    }
    this.pendingAcquires += 1;
    this.telemetry.peakWaiting = Math.max(this.telemetry.peakWaiting, this.pendingAcquires);
    try {
      return await this.#acquireLoop(identity);
    } finally {
      this.pendingAcquires -= 1;
    }
  }

  async #acquireLoop(identity) {
    let connection = this.#findCapacity(identity);
    if (!connection && this.#canOpen(identity)) {
      connection = await this.#ensureConnection(identity);
    }

    for (;;) {
      if (this.closed) throw new PoolError('POOL_CLOSED', 'Connection pool closed while acquiring');
      if (!this.config.isIdentityCurrent(identity)) {
        throw new PoolError('IDENTITY_STALE', 'Identity changed while request was waiting', {
          identityKey: identity.key,
        });
      }

      if (connection) {
        const lease = this.#tryLease(connection, identity);
        if (lease) return lease;
      }

      const alternative = this.#findCapacity(identity);
      if (alternative) {
        connection = alternative;
        continue;
      }

      if (this.#canOpen(identity)) {
        connection = await this.#ensureConnection(identity);
        continue;
      }

      await this.#waitCapacity(identity.key);
    }
  }

  #streamCapacity(connection) {
    const remoteMax = connection.session?.remoteSettings?.maxConcurrentStreams;
    const remoteLimit = Number.isFinite(remoteMax) && remoteMax > 0 ? remoteMax : Infinity;
    return Math.min(this.limits.maxStreamsPerConnection, remoteLimit);
  }

  #findCapacity(identity) {
    const candidates = this.connectionsByKey.get(identity.key);
    if (!candidates) return null;
    for (const connection of candidates) {
      if (connection.closed || connection.state !== 'available' || connection.goaway) continue;
      if (connection.session?.destroyed || connection.socket?.destroyed) continue;
      if (connection.activeStreams >= this.#streamCapacity(connection)) continue;
      return connection;
    }
    return null;
  }

  #tryLease(connection, identity) {
    if (!connection || connection.closed || connection.state !== 'available' || connection.goaway) return null;
    if (connection.identity.key !== identity.key) return null;
    if (connection.activeStreams >= this.#streamCapacity(connection)) return null;
    if (!this.config.isIdentityCurrent(identity)) return null;

    const reused = connection.leaseCount > 0;
    connection.leaseCount += 1;
    connection.activeStreams += 1;
    connection.totalStreams += 1;
    connection.lastUsedPerf = performance.now();
    this.activeStreamsTotal += 1;
    this.telemetry.peakActiveStreams = Math.max(this.telemetry.peakActiveStreams, this.activeStreamsTotal);

    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      connection.activeStreams = Math.max(0, connection.activeStreams - 1);
      this.activeStreamsTotal = Math.max(0, this.activeStreamsTotal - 1);
      if (connection.state === 'draining' && connection.activeStreams === 0) {
        this.closeConnection(connection, 'drain-complete');
      }
      this.#notifyCapacity(identity.key);
    };

    return {
      connection,
      identity: connection.identity,
      reused,
      release,
    };
  }

  #canOpen(identity) {
    const key = identity.key;
    const keyConnections = this.connectionsByKey.get(key)?.size || 0;
    const keyConnecting = this.connecting.has(key) ? 1 : 0;
    if (keyConnections + keyConnecting >= this.limits.maxConnectionsPerIdentity) return false;
    const totalTracked = this.byId.size + this.connecting.size;
    return totalTracked < this.limits.maxConnectionsTotal;
  }

  #ensureConnection(identity) {
    const existing = this.connecting.get(identity.key);
    if (existing) return existing;
    const promise = this.#openConnection(identity).finally(() => {
      this.connecting.delete(identity.key);
      this.#notifyCapacity(identity.key);
    });
    this.connecting.set(identity.key, promise);
    return promise;
  }

  async #openConnection(identity) {
    this.telemetry.reconnectAttempts += 1;
    const releaseHandshakeSlot = await this.handshakeSemaphore.acquire();
    let session = null;
    let connection = null;
    const startedPerf = performance.now();
    const handshakeRecord = {
      identityKey: identity.key,
      sni: identity.sni,
      tenantId: identity.tenantId,
      clusterId: identity.clusterId,
      routeRevision: identity.routeRevision,
      address: identity.address,
      certificateId: identity.certificateId,
      expectedFingerprint: identity.fingerprintSha256,
      startedPerf: Number((performance.now() - this.telemetry.startPerf).toFixed(3)),
    };

    try {
      await this.keyReconnectLimiter.acquire(identity.key);
      await this.globalReconnectLimiter.acquire();

      const authority = `https://${identity.host}:${identity.port}`;
      session = http2.connect(authority, {
        servername: identity.sni,
        ca: this.caPem,
        rejectUnauthorized: true,
        minVersion: 'TLSv1.2',
        ALPNProtocols: ['h2'],
        checkServerIdentity: (_hostname, certificate) => this.#checkPeerCertificate(certificate, identity),
        settings: {
          maxConcurrentStreams: 1024,
          headerTableSize: 4096,
        },
      });

      const socket = session.socket;
      handshakeRecord.localPort = socket?.localPort || null;
      handshakeRecord.remotePort = socket?.remotePort || null;
      socket?.on?.('secureConnect', () => {
        handshakeRecord.tlsProtocol = socket.getProtocol?.() || null;
        handshakeRecord.alpn = socket.alpnProtocol || null;
      });

      await new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          reject(new PoolError('HANDSHAKE_TIMEOUT', `Handshake to ${identity.address} timed out`, {
            address: identity.address,
          }));
        }, this.limits.connectTimeoutMs);
        const onConnect = () => {
          clearTimeout(timer);
          resolve();
        };
        const onError = (error) => {
          clearTimeout(timer);
          reject(error);
        };
        session.once('connect', onConnect);
        session.once('error', onError);
      });

      const x509 = socket?.getPeerX509Certificate?.();
      const legacyPeer = socket?.getPeerCertificate?.();
      const actualFingerprint = x509
        ? fingerprintFromX509(x509)
        : normalizeFingerprint(legacyPeer?.fingerprint);
      const actualDnsNames = x509 ? dnsNamesFromX509(x509) : [];
      handshakeRecord.completedPerf = Number((performance.now() - this.telemetry.startPerf).toFixed(3));
      handshakeRecord.durationMs = Number((performance.now() - startedPerf).toFixed(3));
      handshakeRecord.actualFingerprint = actualFingerprint;
      handshakeRecord.actualDnsNames = actualDnsNames;
      handshakeRecord.alpn = socket?.alpnProtocol || identity.alpn;
      handshakeRecord.admitted = true;

      if (actualFingerprint !== identity.fingerprintSha256) {
        handshakeRecord.admitted = false;
        handshakeRecord.reason = 'FINGERPRINT_MISMATCH';
        this.telemetry.recordHandshake(handshakeRecord);
        this.telemetry.addViolation('CERTIFICATE_FINGERPRINT_MISMATCH', {
          identityKey: identity.key,
          expected: identity.fingerprintSha256,
          actual: actualFingerprint,
        });
        throw new PoolError('CERTIFICATE_MISMATCH', 'Upstream certificate fingerprint does not match identity', {
          expected: identity.fingerprintSha256,
          actual: actualFingerprint,
        });
      }
      if (!certificateCoversSni({ dnsNames: actualDnsNames.length ? actualDnsNames : identity.dnsNames || [] }, identity.sni)) {
        handshakeRecord.admitted = false;
        handshakeRecord.reason = 'SAN_MISMATCH';
        this.telemetry.recordHandshake(handshakeRecord);
        throw new PoolError('CERTIFICATE_SAN_MISMATCH', `Certificate does not cover ${identity.sni}`, {
          dnsNames: actualDnsNames,
        });
      }
      if (socket?.alpnProtocol && socket.alpnProtocol !== 'h2') {
        handshakeRecord.admitted = false;
        handshakeRecord.reason = 'ALPN_MISMATCH';
        this.telemetry.recordHandshake(handshakeRecord);
        throw new PoolError('ALPN_MISMATCH', `Expected h2, got ${socket.alpnProtocol}`);
      }

      connection = {
        id: `up-conn-${uuid()}`,
        identity,
        session,
        socket,
        state: 'available',
        activeStreams: 0,
        leaseCount: 0,
        totalStreams: 0,
        goaway: false,
        goawayCode: null,
        createdAt: Date.now(),
        connectPerf: performance.now(),
        lastUsedPerf: performance.now(),
        drainReason: null,
        drainStartedPerf: null,
        drainTimer: null,
        closed: false,
        actualFingerprint,
        actualDnsNames,
        handshake: handshakeRecord,
      };

      this.byId.set(connection.id, connection);
      let keySet = this.connectionsByKey.get(identity.key);
      if (!keySet) {
        keySet = new Set();
        this.connectionsByKey.set(identity.key, keySet);
      }
      keySet.add(connection);

      this.telemetry.connectionOpens += 1;
      this.telemetry.recordHandshake(handshakeRecord);
      this.telemetry.peakConnections = Math.max(this.telemetry.peakConnections, this.byId.size);
      this.telemetry.recordPoolEvent('opened', {
        connectionId: connection.id,
        identityKey: identity.key,
        sni: identity.sni,
        tenantId: identity.tenantId,
        clusterId: identity.clusterId,
        routeRevision: identity.routeRevision,
        address: identity.address,
        certificateId: identity.certificateId,
        fingerprint: actualFingerprint,
        durationMs: handshakeRecord.durationMs,
      });

      session.on('goaway', (code) => {
        if (connection.closed) return;
        connection.goaway = true;
        connection.goawayCode = code;
        this.telemetry.recordPoolEvent('goaway-received', {
          connectionId: connection.id,
          identityKey: identity.key,
          code,
        });
        this.drainConnection(connection, `upstream-goaway-${code}`);
      });
      session.on('close', () => {
        this.closeConnection(connection, 'session-close');
      });
      session.on('error', (error) => {
        this.telemetry.recordPoolEvent('session-error', {
          connectionId: connection.id,
          identityKey: identity.key,
          error: error.message,
          code: error.code,
        });
        if (!connection.closed) this.closeConnection(connection, `session-error:${error.code || error.message}`);
      });
      socket?.on?.('error', (error) => {
        this.telemetry.recordPoolEvent('socket-error', {
          connectionId: connection.id,
          error: error.message,
          code: error.code,
        });
        if (!connection.closed) this.closeConnection(connection, `socket-error:${error.code || error.message}`);
      });

      if (!this.config.isIdentityCurrent(identity)) {
        this.drainConnection(connection, 'identity-changed-during-handshake');
      }

      return connection;
    } catch (error) {
      this.telemetry.connectionFailures += 1;
      handshakeRecord.admitted = false;
      handshakeRecord.error = error?.message || String(error);
      if (!handshakeRecord.reason) handshakeRecord.reason = error?.code || 'CONNECT_FAILED';
      this.telemetry.recordHandshake(handshakeRecord);
      this.telemetry.recordPoolEvent('connect-failed', {
        identityKey: identity.key,
        sni: identity.sni,
        clusterId: identity.clusterId,
        error: error?.message || String(error),
        code: error?.code,
      });
      if (session && !session.destroyed) {
        try { session.destroy(); } catch { /* ignore */ }
      }
      throw error;
    } finally {
      releaseHandshakeSlot();
    }
  }

  #checkPeerCertificate(cert, identity) {
    try {
      const identityError = tls.checkServerIdentity(identity.sni, cert);
      if (identityError) return identityError;
      const fingerprint256 = cert?.fingerprint256 ? normalizeFingerprint(cert.fingerprint256) : null;
      if (fingerprint256 && fingerprint256 !== identity.fingerprintSha256) {
        return new Error(`Certificate SHA-256 mismatch for ${identity.sni}: expected ${identity.fingerprintSha256}, got ${fingerprint256}`);
      }
      const sanText = String(cert?.subjectaltname || '');
      const names = sanText.split(',').map((part) => /DNS:(.+)$/i.exec(part.trim())?.[1]).filter(Boolean);
      if (names.length && !certificateCoversSni({ dnsNames: names }, identity.sni)) {
        return new Error(`Certificate SAN mismatch for ${identity.sni}: ${sanText}`);
      }
      return undefined;
    } catch (error) {
      return error;
    }
  }

  #handleConfigUpdate(snapshot) {
    for (const connection of [...this.byId.values()]) {
      if (connection.closed) continue;
      if (!this.config.isIdentityCurrent(connection.identity, snapshot)) {
        this.drainConnection(connection, `config-revision-${snapshot.revision}`);
      }
    }
    this.#notifyAllCapacity();
  }

  drainConnection(connection, reason) {
    if (!connection || connection.closed || connection.state === 'draining') return;
    connection.state = 'draining';
    connection.drainReason = reason;
    connection.drainStartedPerf = performance.now();
    this.telemetry.recordPoolEvent('drain', {
      connectionId: connection.id,
      identityKey: connection.identity.key,
      reason,
      activeStreams: connection.activeStreams,
      routeRevision: connection.identity.routeRevision,
      certificateId: connection.identity.certificateId,
    });
    this.#notifyCapacity(connection.identity.key);
    if (connection.activeStreams === 0) {
      this.closeConnection(connection, 'drain-complete');
      return;
    }
    if (connection.drainTimer) clearTimeout(connection.drainTimer);
    connection.drainTimer = setTimeout(() => {
      this.telemetry.recordPoolEvent('drain-deadline-force-close', {
        connectionId: connection.id,
        reason,
        activeStreams: connection.activeStreams,
      });
      this.closeConnection(connection, `drain-timeout:${reason}`, { force: true });
    }, this.limits.drainTimeoutMs);
    connection.drainTimer.unref?.();
  }

  closeConnection(connection, reason, { force = false } = {}) {
    if (!connection || connection.closed) return;
    connection.closed = true;
    connection.state = 'closed';
    if (connection.drainTimer) clearTimeout(connection.drainTimer);
    this.byId.delete(connection.id);
    const keySet = this.connectionsByKey.get(connection.identity.key);
    if (keySet) {
      keySet.delete(connection);
      if (keySet.size === 0) this.connectionsByKey.delete(connection.identity.key);
    }
    this.#notifyAllCapacity();
    this.telemetry.recordPoolEvent('closed', {
      connectionId: connection.id,
      identityKey: connection.identity.key,
      reason,
      force,
      activeStreamsAtClose: connection.activeStreams,
      leaseCount: connection.leaseCount,
      totalStreams: connection.totalStreams,
      lifetimeMs: Number((performance.now() - connection.connectPerf).toFixed(2)),
      drainMs: connection.drainStartedPerf
        ? Number((performance.now() - connection.drainStartedPerf).toFixed(2))
        : null,
    });
    try {
      if (force) connection.session?.destroy?.();
      else connection.session?.close?.();
    } catch { /* socket already gone */ }
    try {
      connection.socket?.destroy?.();
    } catch { /* ignore */ }
  }

  #waitCapacity(key) {
    return new Promise((resolve) => {
      let waiters = this.capacityWaiters.get(key);
      if (!waiters) {
        waiters = new Set();
        this.capacityWaiters.set(key, waiters);
      }
      waiters.add(resolve);
    });
  }

  #notifyCapacity(key) {
    const waiters = this.capacityWaiters.get(key);
    if (!waiters) return;
    for (const resolve of waiters) resolve();
    waiters.clear();
  }

  #notifyAllCapacity() {
    for (const key of [...this.capacityWaiters.keys()]) this.#notifyCapacity(key);
  }

  async close({ drainWaitMs = 1500 } = {}) {
    this.closed = true;
    this.config.off('update', this.#onConfigUpdate);
    for (const connection of [...this.byId.values()]) {
      this.drainConnection(connection, 'pool-shutdown');
    }
    const deadline = performance.now() + drainWaitMs;
    while (this.activeStreamsTotal > 0 && performance.now() < deadline) {
      await sleep(10);
    }
    for (const connection of [...this.byId.values()]) {
      this.closeConnection(connection, 'pool-shutdown-forced', { force: true });
    }
    this.#notifyAllCapacity();
  }

  distribution() {
    return [...this.byId.values()].map((connection) => ({
      connectionId: connection.id,
      state: connection.state,
      goaway: connection.goaway,
      activeStreams: connection.activeStreams,
      leaseCount: connection.leaseCount,
      totalStreams: connection.totalStreams,
      actualFingerprint: connection.actualFingerprint,
      actualDnsNames: connection.actualDnsNames,
      drainReason: connection.drainReason,
      identity: connection.identity,
      handshake: connection.handshake,
    }));
  }
}
