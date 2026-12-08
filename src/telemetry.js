import { summarizeLatencies } from './util.js';

export class Telemetry {
  constructor() {
    this.startedAt = new Date().toISOString();
    this.startPerf = performance.now();
    this.seq = 0;
    this.events = [];
    this.requests = [];
    this.handshakes = [];
    this.poolEvents = [];
    this.upstreamEvents = [];
    this.configUpdates = [];
    this.clientHandshakes = [];
    this.peakConnections = 0;
    this.peakWaiting = 0;
    this.peakActiveStreams = 0;
    this.connectionOpens = 0;
    this.connectionFailures = 0;
    this.reconnectAttempts = 0;
    this.certMismatchAdmitted = 0;
    this.silentTruncations = 0;
    this.invariantViolations = [];
  }

  event(type, data = {}) {
    const event = {
      seq: ++this.seq,
      at: new Date().toISOString(),
      perf: Number((performance.now() - this.startPerf).toFixed(3)),
      type,
      ...data,
    };
    this.events.push(event);
    return event;
  }

  recordRequest(record) {
    this.requests.push({ seq: this.requests.length + 1, ...record });
  }

  recordHandshake(record) {
    this.handshakes.push({ seq: this.handshakes.length + 1, ...record });
  }

  recordClientHandshake(record) {
    this.clientHandshakes.push({ seq: this.clientHandshakes.length + 1, ...record });
  }

  recordPoolEvent(type, data = {}) {
    const event = this.event(`pool.${type}`, data);
    this.poolEvents.push(event);
    return event;
  }

  recordUpstreamEvent(type, data = {}) {
    const event = this.event(`upstream.${type}`, data);
    this.upstreamEvents.push(event);
    return event;
  }

  recordConfigUpdate(snapshot, batch) {
    const record = {
      revision: snapshot.revision,
      batchId: snapshot.batchId,
      committedAt: snapshot.committedAt,
      perf: Number((snapshot.commitPerf - this.startPerf).toFixed(3)),
      routeCount: snapshot.routes.size,
      certificateCount: snapshot.certificates.size,
      clusterCount: snapshot.clusters.size,
      batch,
    };
    this.configUpdates.push(record);
    this.event('config.update', record);
    return record;
  }

  addViolation(code, details) {
    const violation = { code, at: new Date().toISOString(), perf: performance.now() - this.startPerf, details };
    this.invariantViolations.push(violation);
    this.event('invariant.violation', violation);
    return violation;
  }

  summary() {
    const requests = this.requests;
    const successful = requests.filter((request) => request.ok);
    const reused = requests.filter((request) => request.reused);
    const routingLatencies = requests.map((request) => request.routingMs ?? 0).filter(Number.isFinite);
    const totalLatencies = requests.map((request) => request.totalMs ?? 0).filter(Number.isFinite);
    const failures = requests.filter((request) => !request.ok);
    return {
      durationMs: Number((performance.now() - this.startPerf).toFixed(2)),
      requests: {
        total: requests.length,
        successful: successful.length,
        failed: failures.length,
        successRate: requests.length ? Number((successful.length / requests.length).toFixed(6)) : 0,
        reused: reused.length,
        reuseRate: requests.length ? Number((reused.length / requests.length).toFixed(6)) : 0,
        byStatus: requests.reduce((acc, request) => {
          const key = String(request.status ?? 'transport-error');
          acc[key] = (acc[key] || 0) + 1;
          return acc;
        }, {}),
        byTenant: requests.reduce((acc, request) => {
          const key = request.sni || 'unknown';
          acc[key] = acc[key] || { total: 0, ok: 0, reused: 0 };
          acc[key].total += 1;
          if (request.ok) acc[key].ok += 1;
          if (request.reused) acc[key].reused += 1;
          return acc;
        }, {}),
      },
      latency: {
        routing: summarizeLatencies(routingLatencies),
        total: summarizeLatencies(totalLatencies),
      },
      handshakes: {
        upstreamClient: this.handshakes.filter((handshake) => handshake.side !== 'upstream-server').length,
        upstreamServer: this.handshakes.filter((handshake) => handshake.side === 'upstream-server').length,
        downstreamServer: this.clientHandshakes.length,
        totalTlsObservations: this.handshakes.length + this.clientHandshakes.length,
        failures: this.connectionFailures,
        opens: this.connectionOpens,
        reconnectAttempts: this.reconnectAttempts,
      },
      pool: {
        peakConnections: this.peakConnections,
        peakWaiting: this.peakWaiting,
        peakActiveStreams: this.peakActiveStreams,
        events: this.poolEvents.length,
      },
      configUpdates: this.configUpdates.length,
      invariantViolations: this.invariantViolations.length,
      silentTruncations: this.silentTruncations,
      certMismatchAdmitted: this.certMismatchAdmitted,
    };
  }
}
