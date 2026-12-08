import { EventEmitter } from 'node:events';
import {
  canonicalSni,
  certificateCoversSni,
  normalizeAddress,
  normalizeFingerprint,
} from './util.js';

export class ConfigError extends Error {
  constructor(code, message, details = {}) {
    super(message);
    this.name = 'ConfigError';
    this.code = code;
    this.details = details;
  }
}

export function buildIdentityKey(parts) {
  return [
    parts.sni,
    parts.tenantId,
    parts.clusterId,
    parts.routeRevision,
    parts.address,
    parts.clusterEpoch,
    parts.certificateId,
    parts.fingerprintSha256,
    parts.alpn,
  ].join('\u001f');
}

export function normalizeRouteInput(input) {
  const sni = canonicalSni(input.sni || input.serverName);
  let address = null;
  if (input.upstreamAddress || input.address || input.host || input.port) {
    address = normalizeAddress(input.upstreamAddress || input.address || `${input.host}:${input.port}`).address;
  }
  return {
    id: String(input.id || `${input.tenantId || input.clusterId}:${sni}`),
    sni,
    clusterId: String(input.clusterId),
    tenantId: String(input.tenantId || input.clusterId),
    routeRevision: String(input.routeRevision || input.revision || 'route-v1'),
    address,
    host: address ? normalizeAddress(address).host : null,
    port: address ? normalizeAddress(address).port : null,
    certificateId: String(input.certificateId),
    alpn: input.alpn || 'h2',
    enabled: input.enabled !== false,
    priority: Number.isFinite(Number(input.priority)) ? Number(input.priority) : 0,
  };
}

function wildcardMatches(pattern, name) {
  if (!pattern.startsWith('*.')) return pattern === name;
  const base = pattern.slice(2);
  const nameLabels = name.split('.');
  const baseLabels = base.split('.');
  return nameLabels.length === baseLabels.length + 1
    && nameLabels.slice(1).join('.') === base;
}

function buildSnapshot(batch, previous) {
  const certificates = new Map(previous?.certificates || []);
  for (const certificate of batch.certificates || []) {
    const fingerprintSha256 = normalizeFingerprint(
      certificate.fingerprintSha256 || certificate.fingerprint,
    );
    certificates.set(certificate.id || certificate.certificateId, {
      id: certificate.id || certificate.certificateId,
      fingerprintSha256,
      dnsNames: [...(certificate.dnsNames || certificate.san || [])],
      commonName: certificate.commonName || certificate.subject || '',
      generation: Number(certificate.generation || 1),
    });
  }

  const clusters = new Map(previous?.clusters || []);
  const clusterUpdates = [...(batch.clusters || []), ...(batch.clusterUpdates || [])];
  for (const update of clusterUpdates) {
    const clusterId = String(update.clusterId || update.id);
    const existing = clusters.get(clusterId) || { clusterId, epoch: 0 };
    let endpoint = existing.endpoint;
    if (update.endpoint || update.upstreamAddress || update.address) {
      endpoint = normalizeAddress(update.endpoint || update.upstreamAddress || update.address).address;
    }
    clusters.set(clusterId, {
      clusterId,
      active: update.active !== undefined ? Boolean(update.active) : existing.active !== false,
      endpoint,
      epoch: Number(update.epoch ?? existing.epoch ?? 0),
    });
  }

  const routes = new Map(previous?.routes || []);
  for (const routeId of batch.removeRouteIds || []) routes.delete(String(routeId));
  for (const routeInput of batch.routes || []) {
    const route = normalizeRouteInput(routeInput);
    routes.set(route.id, route);
  }

  const revision = Number(batch.revision);
  if (!Number.isInteger(revision) || revision <= 0) {
    throw new ConfigError('INVALID_REVISION', `Batch revision must be a positive integer: ${batch.revision}`);
  }

  return Object.freeze({
    revision,
    batchId: batch.id || `batch-${revision}`,
    committedAt: batch.committedAt || Date.now(),
    commitPerf: performance.now(),
    routes,
    certificates,
    clusters,
  });
}

export class ConfigStore extends EventEmitter {
  constructor(initialBatch = null) {
    super();
    this.snapshot = null;
    this.appliedRevisions = new Set();
    this.staleBatches = [];
    this.rejectedBatches = [];
    if (initialBatch) this.commit(initialBatch);
  }

  commit(batch) {
    const revision = Number(batch.revision);
    if (this.snapshot && Number.isInteger(revision) && revision <= this.snapshot.revision) {
      const record = {
        revision,
        batchId: batch.id,
        at: Date.now(),
        reason: 'STALE_REVISION',
        currentRevision: this.snapshot.revision,
      };
      this.staleBatches.push(record);
      this.emit('stale', record, batch);
      return { applied: false, reason: 'STALE_REVISION', snapshot: this.snapshot, record };
    }

    let snapshot;
    try {
      snapshot = buildSnapshot(batch, this.snapshot);
    } catch (error) {
      const record = { revision, batchId: batch.id, at: Date.now(), reason: error.code || 'INVALID_BATCH', message: error.message };
      this.rejectedBatches.push(record);
      this.emit('rejected', record, batch);
      return { applied: false, reason: record.reason, error, snapshot: this.snapshot, record };
    }

    this.snapshot = snapshot;
    this.appliedRevisions.add(snapshot.revision);
    this.emit('update', snapshot, batch);
    return { applied: true, snapshot };
  }

  resolveRoute(sni, snapshot = this.snapshot) {
    if (!snapshot) throw new ConfigError('NO_CONFIG', 'Configuration has not been committed');
    const normalized = canonicalSni(sni);
    const enabledRoutes = [...snapshot.routes.values()].filter((route) => route.enabled);
    const exact = enabledRoutes
      .filter((route) => route.sni === normalized)
      .sort((a, b) => b.priority - a.priority || a.id.localeCompare(b.id));
    if (exact.length) return { route: exact[0], matchedPattern: exact[0].sni, matchType: 'exact' };

    const wildcards = enabledRoutes
      .filter((route) => route.sni.startsWith('*.') && wildcardMatches(route.sni, normalized))
      .sort((a, b) => {
        const aLabels = a.sni.split('.').length;
        const bLabels = b.sni.split('.').length;
        return bLabels - aLabels || b.priority - a.priority || a.id.localeCompare(b.id);
      });
    if (wildcards.length) return { route: wildcards[0], matchedPattern: wildcards[0].sni, matchType: 'wildcard' };
    throw new ConfigError('ROUTE_NOT_FOUND', `No enabled route for SNI ${normalized}`, { sni: normalized });
  }

  resolveIdentity(sni, snapshot = this.snapshot) {
    const { route } = this.resolveRoute(sni, snapshot);
    const certificate = snapshot.certificates.get(route.certificateId);
    if (!certificate) {
      throw new ConfigError('CERTIFICATE_NOT_FOUND', `Route ${route.id} references missing certificate ${route.certificateId}`, {
        routeId: route.id,
        certificateId: route.certificateId,
      });
    }
    if (!certificateCoversSni(certificate, route.sni.startsWith('*.') ? canonicalSni(sni) : route.sni)) {
      throw new ConfigError('CERTIFICATE_SNI_MISMATCH', `Certificate ${certificate.id} does not cover ${sni}`, {
        sni: canonicalSni(sni),
        dnsNames: certificate.dnsNames,
      });
    }
    const cluster = snapshot.clusters.get(route.clusterId);
    if (!cluster) {
      throw new ConfigError('CLUSTER_NOT_FOUND', `Route ${route.id} references missing cluster ${route.clusterId}`, {
        clusterId: route.clusterId,
      });
    }
    if (cluster.active === false) {
      throw new ConfigError('CLUSTER_INACTIVE', `Cluster ${route.clusterId} is inactive`, { clusterId: route.clusterId });
    }
    const address = cluster.endpoint || route.address;
    const normalizedAddress = normalizeAddress(address);
    const identity = {
      sni: canonicalSni(sni),
      tenantId: route.tenantId,
      clusterId: route.clusterId,
      routeId: route.id,
      routeRevision: route.routeRevision,
      address: normalizedAddress.address,
      host: normalizedAddress.host,
      port: normalizedAddress.port,
      clusterEpoch: String(cluster.epoch ?? 0),
      certificateId: certificate.id,
      fingerprintSha256: certificate.fingerprintSha256,
      alpn: route.alpn || 'h2',
      configRevision: snapshot.revision,
      committedAt: snapshot.committedAt,
      commitPerf: snapshot.commitPerf,
    };
    identity.key = buildIdentityKey(identity);
    return identity;
  }

  isIdentityCurrent(identity, snapshot = this.snapshot) {
    if (!snapshot || !identity?.sni) return false;
    try {
      const current = this.resolveIdentity(identity.sni, snapshot);
      return current.key === identity.key;
    } catch {
      return false;
    }
  }

  exportSnapshot() {
    return {
      revision: this.snapshot?.revision,
      committedAt: this.snapshot?.committedAt,
      routes: this.snapshot ? [...this.snapshot.routes.values()] : [],
      certificates: this.snapshot ? [...this.snapshot.certificates.values()] : [],
      clusters: this.snapshot ? [...this.snapshot.clusters.values()] : [],
    };
  }
}
