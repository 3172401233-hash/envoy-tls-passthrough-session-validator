import { CertFactory } from './cert-factory.js';
import { ConfigStore } from './config.js';
import { Gateway } from './gateway.js';
import { LoadGenerator } from './loadgen.js';
import { Telemetry } from './telemetry.js';
import { UpstreamFleet } from './upstream-fleet.js';
import { createSeededRandom, sleep, summarizeLatencies } from './util.js';

const certMeta = (material) => ({
  id: material.id,
  certificateId: material.id,
  fingerprintSha256: material.fingerprintSha256,
  dnsNames: material.dnsNames,
  commonName: material.commonName,
  generation: material.id.includes('-v2') ? 2 : 1,
});

const routeA = (overrides = {}) => ({
  id: 'route-a',
  sni: 'a.example.test',
  clusterId: 'cluster-a',
  tenantId: 'tenant-a',
  certificateId: 'cert-a-v1',
  routeRevision: 'a-r1',
  priority: 10,
  ...overrides,
});
const routeB = (overrides = {}) => ({
  id: 'route-b',
  sni: 'b.example.test',
  clusterId: 'cluster-b',
  tenantId: 'tenant-b',
  certificateId: 'cert-b-v1',
  routeRevision: 'b-r1',
  priority: 10,
  ...overrides,
});
const routeC = (overrides = {}) => ({
  id: 'route-c',
  sni: 'c.example.test',
  clusterId: 'cluster-c',
  tenantId: 'tenant-c',
  certificateId: 'cert-c-v1',
  routeRevision: 'c-r1',
  priority: 10,
  ...overrides,
});

async function runRound(options) {
  const round = options.round ?? 1;
  const timeScale = options.timeScale ?? 1;
  const concurrency = options.concurrency ?? 48;
  const warmRequests = options.warmRequests ?? 144;
  const tailMs = options.tailMs ?? 900;
  const seed = (options.seed ?? 72013) + round * 7919;
  const random = createSeededRandom(seed);
  const telemetry = new Telemetry();
  const certFactory = await CertFactory.create();

  const certA1 = await certFactory.issueLeaf({
    id: `cert-a-v1-r${round}`,
    dnsNames: ['a.example.test'],
  });
  const certA2 = await certFactory.issueLeaf({
    id: `cert-a-v2-r${round}`,
    dnsNames: ['a.example.test', 'shared.example.test'],
  });
  const certB1 = await certFactory.issueLeaf({
    id: `cert-b-v1-r${round}`,
    dnsNames: ['b.example.test', 'shared.example.test'],
  });
  const certB2 = await certFactory.issueLeaf({
    id: `cert-b-v2-r${round}`,
    dnsNames: ['b.example.test', 'shared.example.test', 'overlap.example.test'],
  });
  const certC1 = await certFactory.issueLeaf({
    id: `cert-c-v1-r${round}`,
    dnsNames: ['c.example.test'],
  });
  const certC2 = await certFactory.issueLeaf({
    id: `cert-c-v2-r${round}`,
    dnsNames: ['c.example.test'],
  });

  const fleet = new UpstreamFleet({ telemetry });
  const clusterA = await fleet.createCluster({
    clusterId: 'cluster-a',
    instanceId: `up-a-r${round}`,
    certMaterial: certA1,
  });
  const clusterB = await fleet.createCluster({
    clusterId: 'cluster-b',
    instanceId: `up-b-r${round}`,
    certMaterial: certB1,
  });
  const clusterC = await fleet.createCluster({
    clusterId: 'cluster-c',
    instanceId: `up-c-r${round}`,
    certMaterial: certC1,
  });
  const clusterABlue = await fleet.createCluster({
    clusterId: 'cluster-a-blue',
    instanceId: `up-a-blue-r${round}`,
    certMaterial: certA2,
  });

  const certMaterials = new Map();
  for (const material of [certA1, certA2, certB1, certB2, certC1, certC2]) {
    certMaterials.set(material.id, material);
  }

  const initialBatch = {
    revision: 1,
    id: `initial-r${round}`,
    certificates: [certMeta(certA1), certMeta(certB1), certMeta(certC1)],
    clusters: [
      { clusterId: 'cluster-a', active: true, endpoint: clusterA.endpoint, epoch: 1 },
      { clusterId: 'cluster-b', active: true, endpoint: clusterB.endpoint, epoch: 1 },
      { clusterId: 'cluster-c', active: true, endpoint: clusterC.endpoint, epoch: 1 },
      { clusterId: 'cluster-a-blue', active: true, endpoint: clusterABlue.endpoint, epoch: 1 },
    ],
    routes: [
      routeA({ certificateId: certA1.id }),
      routeB({ certificateId: certB1.id }),
      routeC({ certificateId: certC1.id }),
    ],
  };
  const config = new ConfigStore(initialBatch);
  telemetry.recordConfigUpdate(config.snapshot, initialBatch);

  const poolLimits = {
    maxConnectionsTotal: options.maxConnectionsTotal ?? 24,
    maxConnectionsPerIdentity: options.maxConnectionsPerIdentity ?? 2,
    maxStreamsPerConnection: options.maxStreamsPerConnection ?? 6,
    maxWaitingRequests: options.maxWaitingRequests ?? 512,
    maxHandshakes: options.maxHandshakes ?? 8,
    reconnectPerKeyBurst: 3,
    reconnectPerKeyPerSecond: 24,
    reconnectGlobalBurst: 16,
    reconnectGlobalPerSecond: 96,
    connectTimeoutMs: 3000,
    drainTimeoutMs: 8000,
  };

  const gateway = new Gateway({
    config,
    certMaterials,
    telemetry,
    caPem: certFactory.caPem,
    host: '127.0.0.1',
    port: 0,
    poolLimits,
    requestTimeoutMs: 15000,
  });
  await gateway.start();

  const tenants = [
    { sni: 'a.example.test', tenantId: 'tenant-a', clusterId: 'cluster-a' },
    { sni: 'b.example.test', tenantId: 'tenant-b', clusterId: 'cluster-b' },
    { sni: 'c.example.test', tenantId: 'tenant-c', clusterId: 'cluster-c' },
  ];
  const loadgen = new LoadGenerator({
    port: gateway.port,
    caPem: certFactory.caPem,
    concurrency,
    seed,
  });

  const warmJobs = LoadGenerator.createJobs({
    requests: warmRequests,
    tenants,
    seed: `warm-r${round}`,
    chunks: 4,
    delayMs: 4,
    padBytes: 48,
  });
  const warmResults = await loadgen.run(warmJobs);
  const warmGatewayRequests = telemetry.requests.filter((request) =>
    String(request.requestId).startsWith(`req-warm-r${round}`));
  const warmReuseRate = warmGatewayRequests.length
    ? warmGatewayRequests.filter((request) => request.reused).length / warmGatewayRequests.length
    : 0;

  let stopContinuousLoad = false;
  let batchIndex = 0;
  const continuousLoadPromise = (async () => {
    while (!stopContinuousLoad) {
      const jobs = LoadGenerator.createJobs({
        requests: 64,
        tenants,
        seed: `load-r${round}-b${batchIndex++}`,
        chunks: 6,
        delayMs: 10,
        padBytes: 96,
      });
      await loadgen.run(jobs);
    }
  })();

  const operations = [];
  const convergenceExpectations = [];
  const clusterExits = [];
  const scaleSleep = async (ms) => sleep(Math.max(1, Math.round(ms * timeScale)));
  const commitBatch = (batch, label) => {
    const result = config.commit(batch);
    if (result.applied) telemetry.recordConfigUpdate(result.snapshot, batch);
    operations.push({
      label,
      revision: batch.revision,
      applied: result.applied,
      reason: result.reason || null,
      perf: result.snapshot ? Number((result.snapshot.commitPerf - telemetry.startPerf).toFixed(3)) : null,
      random: Number(random().toFixed(6)),
    });
    return result;
  };

  await scaleSleep(180);
  fleet.rotateCertificate('cluster-a', certA2);
  let committed = commitBatch({
    revision: 101,
    id: `a-cert-rotation-r${round}`,
    certificates: [certMeta(certA2)],
    clusters: [{ clusterId: 'cluster-a', active: true, endpoint: clusterA.endpoint, epoch: 2 }],
    routes: [routeA({ certificateId: certA2.id, routeRevision: 'a-r2' })],
  }, 'rotate-a-cert-and-route');
  convergenceExpectations.push({
    name: 'a-cert-rotation',
    commitPerf: committed.snapshot.commitPerf - telemetry.startPerf,
    newRouteRevision: 'a-r2',
    newCertificateId: certA2.id,
    oldRouteRevision: 'a-r1',
    oldCertificateId: certA1.id,
  });

  await scaleSleep(260);
  fleet.rotateCertificate('cluster-b', certB2);
  committed = commitBatch({
    revision: 102,
    id: `b-partial-cert-rotation-r${round}`,
    certificates: [certMeta(certB2)],
    clusters: [{ clusterId: 'cluster-b', active: true, endpoint: clusterB.endpoint, epoch: 2 }],
    routes: [routeB({ certificateId: certB2.id, routeRevision: 'b-r2' })],
  }, 'rotate-b-overlapping-san-partial');
  convergenceExpectations.push({
    name: 'b-overlapping-san-rotation',
    commitPerf: committed.snapshot.commitPerf - telemetry.startPerf,
    newRouteRevision: 'b-r2',
    newCertificateId: certB2.id,
    oldRouteRevision: 'b-r1',
    oldCertificateId: certB1.id,
  });

  await scaleSleep(220);
  commitBatch({
    revision: 100,
    id: `stale-a-old-update-r${round}`,
    certificates: [certMeta(certA1)],
    clusters: [{ clusterId: 'cluster-a', active: true, endpoint: clusterA.endpoint, epoch: 1 }],
    routes: [routeA({ certificateId: certA1.id, routeRevision: 'a-r1' })],
  }, 'out-of-order-stale-a-v1');

  await scaleSleep(220);
  fleet.rotateCertificate('cluster-c', certC2);
  committed = commitBatch({
    revision: 103,
    id: `c-cert-rotation-r${round}`,
    certificates: [certMeta(certC2)],
    clusters: [{ clusterId: 'cluster-c', active: true, endpoint: clusterC.endpoint, epoch: 2 }],
    routes: [routeC({ certificateId: certC2.id, routeRevision: 'c-r2' })],
  }, 'rotate-c-cert');
  convergenceExpectations.push({
    name: 'c-cert-rotation',
    commitPerf: committed.snapshot.commitPerf - telemetry.startPerf,
    newRouteRevision: 'c-r2',
    newCertificateId: certC2.id,
    oldRouteRevision: 'c-r1',
    oldCertificateId: certC1.id,
  });

  await scaleSleep(260);
  committed = commitBatch({
    revision: 106,
    id: `a-batched-route-failover-r${round}`,
    certificates: [certMeta(certA2)],
    clusters: [
      { clusterId: 'cluster-a', active: false, endpoint: clusterA.endpoint, epoch: 3 },
      { clusterId: 'cluster-a-blue', active: true, endpoint: clusterABlue.endpoint, epoch: 1 },
    ],
    routes: [routeA({
      clusterId: 'cluster-a-blue',
      certificateId: certA2.id,
      routeRevision: 'a-r3',
    })],
  }, 'batch-route-update-and-old-cluster-exit');
  const exitUpdate = telemetry.configUpdates.at(-1);
  clusterExits.push({
    clusterId: 'cluster-a',
    atPerf: exitUpdate.perf,
    revision: 106,
    reason: 'route-repointed-and-cluster-marked-inactive',
  });
  fleet.sendGoAway('cluster-a');
  operations.push({ label: 'old-a-goaway', perf: Number((performance.now() - telemetry.startPerf).toFixed(3)), sessions: 1 });
  setTimeout(() => {
    fleet.stopCluster('cluster-a').catch(() => {});
  }, Math.round(420 * timeScale));

  await scaleSleep(240);
  commitBatch({
    revision: 105,
    id: `late-stale-a-route-r${round}`,
    certificates: [certMeta(certA2)],
    clusters: [{ clusterId: 'cluster-a', active: false, endpoint: clusterA.endpoint, epoch: 3 }],
    routes: [routeA({ certificateId: certA2.id, routeRevision: 'a-r2' })],
  }, 'late-out-of-order-a-route');

  await scaleSleep(220);
  const faultUntil = performance.now() + Math.round(180 * timeScale);
  fleet.setHttpFault('cluster-b', { type: 'http-503', untilPerf: faultUntil });
  operations.push({
    label: 'b-upstream-http-503',
    perf: Number((performance.now() - telemetry.startPerf).toFixed(3)),
    durationMs: Math.round(180 * timeScale),
  });

  await scaleSleep(260);
  const goawayCount = fleet.sendGoAway('cluster-c');
  operations.push({
    label: 'c-upstream-goaway',
    perf: Number((performance.now() - telemetry.startPerf).toFixed(3)),
    sessions: goawayCount,
  });

  await scaleSleep(300);
  const restartEvent = await gateway.restart({
    drainWaitMs: Math.max(400, Math.round(1800 * timeScale)),
  });
  operations.push({
    label: 'proxy-restart',
    perf: restartEvent.telemetry?.events?.length ? null : null,
    port: gateway.port,
  });
  const restartComplete = telemetry.events.filter((event) => event.type === 'gateway.restart-complete').at(-1);
  operations.at(-1).perf = restartComplete?.perf ?? null;

  await scaleSleep(300);
  committed = commitBatch({
    revision: 107,
    id: `c-post-restart-route-version-r${round}`,
    certificates: [certMeta(certC2)],
    clusters: [{ clusterId: 'cluster-c', active: true, endpoint: clusterC.endpoint, epoch: 3 }],
    routes: [routeC({ certificateId: certC2.id, routeRevision: 'c-r3' })],
  }, 'post-restart-c-route-version');
  convergenceExpectations.push({
    name: 'c-post-restart-route-version',
    commitPerf: committed.snapshot.commitPerf - telemetry.startPerf,
    newRouteRevision: 'c-r3',
    newCertificateId: certC2.id,
    oldRouteRevision: 'c-r2',
    oldCertificateId: certC2.id,
  });

  await scaleSleep(250);
  fleet.setHttpFault('cluster-b', {
    type: 'rst',
    untilPerf: performance.now() + Math.round(140 * timeScale),
  });
  operations.push({
    label: 'b-upstream-rst',
    perf: Number((performance.now() - telemetry.startPerf).toFixed(3)),
    durationMs: Math.round(140 * timeScale),
  });

  await scaleSleep(350);

  const convergenceDeadline = Date.now() + 5000;
  while (Date.now() < convergenceDeadline) {
    const pendingConvergence = convergenceExpectations.filter((expectation) =>
      !telemetry.poolEvents.some((event) =>
        event.type === 'pool.lease'
        && event.routeRevision === expectation.newRouteRevision
        && event.certificateId === expectation.newCertificateId
        && event.perf >= expectation.commitPerf - 1));
    if (pendingConvergence.length === 0) break;
    await sleep(20);
  }

  stopContinuousLoad = true;
  await continuousLoadPromise;
  await sleep(tailMs);

  const poolSnapshot = gateway.pool ? gateway.pool.distribution() : [];
  const clientResults = [...loadgen.results];
  await loadgen.close();
  await gateway.close({ drainWaitMs: 1200, reason: 'round-complete' });
  await fleet.close();

  const audit = auditRound({
    telemetry,
    clientResults,
    warmResults,
    warmReuseRate,
    convergenceExpectations,
    clusterExits,
    poolSnapshot,
    poolLimits,
    options,
    operations,
  });

  return {
    round,
    seed,
    durationMs: telemetry.summary().durationMs,
    topology: {
      gatewayPort: gateway.port,
      clusters: {
        'cluster-a': clusterA.endpoint,
        'cluster-b': clusterB.endpoint,
        'cluster-c': clusterC.endpoint,
        'cluster-a-blue': clusterABlue.endpoint,
      },
      certificates: Object.fromEntries([certA1, certA2, certB1, certB2, certC1, certC2].map((m) => [
        m.id,
        { fingerprintSha256: m.fingerprintSha256, dnsNames: m.dnsNames },
      ])),
    },
    operations,
    audit,
    telemetrySummary: telemetry.summary(),
    clientSummary: summarizeClientResults(clientResults),
    poolSnapshot,
    observability: {
      handshakes: telemetry.handshakes,
      downstreamHandshakes: telemetry.clientHandshakes,
      poolLifecycle: telemetry.poolEvents.filter((event) => event.type !== 'pool.lease'),
      configUpdates: telemetry.configUpdates.map(({ batch: _batch, ...record }) => record),
    },
    clientResults,
  };
}

function summarizeClientResults(results) {
  const successful = results.filter((result) => result.ok);
  const complete = results.filter((result) => result.complete);
  const latencies = results.map((result) => result.durationMs || 0);
  return {
    total: results.length,
    successful: successful.length,
    complete: complete.length,
    failed: results.length - successful.length,
    successRate: results.length ? Number((successful.length / results.length).toFixed(6)) : 0,
    reconnects: null,
    latency: summarizeLatencies(latencies),
    validationErrorCounts: results.reduce((acc, result) => {
      for (const error of result.validationErrors || []) {
        const code = error.split(' ')[0];
        acc[code] = (acc[code] || 0) + 1;
      }
      if (!result.ok && !result.validationErrors?.length) {
        acc[result.code || result.error || 'UNKNOWN'] = (acc[result.code || result.error || 'UNKNOWN'] || 0) + 1;
      }
      return acc;
    }, {}),
  };
}

function auditRound(context) {
  const {
    telemetry, clientResults, warmReuseRate, convergenceExpectations,
    clusterExits, poolSnapshot, poolLimits, options,
  } = context;
  const violations = [];
  const addViolation = (code, details) => {
    violations.push({ code, details: JSON.parse(JSON.stringify(details, (key, value) => typeof value === 'bigint' ? String(value) : value)) });
    telemetry.addViolation(code, details);
  };

  const leaseEvents = telemetry.poolEvents.filter((event) => event.type === 'pool.lease');
  const openedEvents = telemetry.poolEvents.filter((event) => event.type === 'pool.opened');
  const openedById = new Map(openedEvents.map((event) => [event.connectionId, event]));
  const leasesByConnection = new Map();
  for (const event of leaseEvents) {
    if (!leasesByConnection.has(event.connectionId)) leasesByConnection.set(event.connectionId, []);
    leasesByConnection.get(event.connectionId).push(event);
  }

  for (const [connectionId, events] of leasesByConnection) {
    const keys = new Set(events.map((event) => event.identityKey));
    if (keys.size !== 1) {
      addViolation('CROSS_IDENTITY_CONNECTION_REUSE', { connectionId, identityKeys: [...keys] });
    }
    const opened = openedById.get(connectionId);
    if (opened && !keys.has(opened.identityKey)) {
      addViolation('LEASE_OPEN_IDENTITY_MISMATCH', { connectionId, openedKey: opened.identityKey, leaseKeys: [...keys] });
    }
  }

  for (const request of telemetry.requests) {
    if (!request.connectionId || !request.identity) continue;
    const matchingLease = leaseEvents.find((event) =>
      event.requestId === request.requestId
      && event.connectionId === request.connectionId
      && event.identityKey === request.identity.key);
    if (!matchingLease) {
      addViolation('GATEWAY_RECORD_WITHOUT_LEASE_AUDIT', {
        requestId: request.requestId,
        connectionId: request.connectionId,
        identityKey: request.identity.key,
      });
    }
    const opened = openedById.get(request.connectionId);
    if (opened && opened.identityKey !== request.identity.key) {
      addViolation('REQUEST_CONNECTION_IDENTITY_MISMATCH', {
        requestId: request.requestId,
        connectionId: request.connectionId,
        openedKey: opened.identityKey,
        requestKey: request.identity.key,
      });
    }
  }

  const gatewayRecordByRequestConnection = new Map();
  for (const request of telemetry.requests) {
    gatewayRecordByRequestConnection.set(`${request.requestId}:${request.connectionId}`, request);
  }
  const availabilityFailures = [];

  for (const result of clientResults) {
    if (!result.ok) {
      const transientAvailability = result.status === 0
        || [429, 502, 503, 504].includes(result.status)
        || /ECONN|REFUSED|RESET|TIMEOUT|closed|stream error/i.test(`${result.code || ''} ${result.error || ''}`);
      const failureRecord = {
        requestId: result.requestId,
        sni: result.sni,
        status: result.status,
        error: result.error,
        code: result.code,
        validationErrors: result.validationErrors || [],
        attempts: result.attempts,
        transientAvailability,
      };
      if (transientAvailability && (result.validationErrors?.length || 0) === 0) {
        availabilityFailures.push(failureRecord);
      } else {
        addViolation('CLIENT_OUTPUT_VALIDATION_FAILED', failureRecord);
      }
      continue;
    }
    const gatewayRecord = gatewayRecordByRequestConnection.get(
      `${result.requestId}:${result.markers.gatewayConnectionId}`,
    );
    if (!gatewayRecord) {
      addViolation('CLIENT_GATEWAY_RECORD_MISSING', {
        requestId: result.requestId,
        gatewayConnectionId: result.markers.gatewayConnectionId,
      });
      continue;
    }
    const identity = gatewayRecord.identity;
    const markerChecks = [
      ['sni', result.markers.sni, identity.sni],
      ['clusterId', result.markers.clusterId, identity.clusterId],
      ['certId', result.markers.certId, identity.certificateId],
      ['certFingerprint', result.markers.certFingerprint, identity.fingerprintSha256],
      ['gatewayRouteRevision', result.markers.gatewayRouteRevision, identity.routeRevision],
      ['gatewayConnectionId', result.markers.gatewayConnectionId, gatewayRecord.connectionId],
    ];
    for (const [field, actual, expected] of markerChecks) {
      if (actual !== expected) {
        addViolation('OUTPUT_IDENTITY_MISMATCH', {
          requestId: result.requestId, field, actual, expected,
        });
      }
    }
    const upstreamHandshake = telemetry.handshakes.find((handshake) =>
      handshake.side === 'upstream-server'
      && handshake.connectionId === result.markers.upstreamConnectionId);
    if (!upstreamHandshake) {
      addViolation('UPSTREAM_HANDSHAKE_OBSERVATION_MISSING', {
        requestId: result.requestId,
        upstreamConnectionId: result.markers.upstreamConnectionId,
      });
    } else {
      if (upstreamHandshake.clusterId !== identity.clusterId) {
        addViolation('UPSTREAM_CLUSTER_MISMATCH', {
          requestId: result.requestId,
          observed: upstreamHandshake.clusterId,
          expected: identity.clusterId,
        });
      }
      if (upstreamHandshake.certId !== identity.certificateId) {
        addViolation('UPSTREAM_CERT_ID_MISMATCH', {
          requestId: result.requestId,
          observed: upstreamHandshake.certId,
          expected: identity.certificateId,
        });
      }
      if (upstreamHandshake.fingerprint !== identity.fingerprintSha256) {
        addViolation('UPSTREAM_CERT_FINGERPRINT_MISMATCH', {
          requestId: result.requestId,
          observed: upstreamHandshake.fingerprint,
          expected: identity.fingerprintSha256,
        });
      }
    }
  }

  for (const handshake of telemetry.handshakes.filter((item) => item.side !== 'upstream-server')) {
    if (handshake.admitted === false) {
      addViolation('UPSTREAM_CLIENT_HANDSHAKE_NOT_ADMITTED_IN_CHAOS', {
        identityKey: handshake.identityKey,
        reason: handshake.reason,
        error: handshake.error,
      });
    }
    if (handshake.actualFingerprint && handshake.expectedFingerprint
      && handshake.actualFingerprint !== handshake.expectedFingerprint) {
      addViolation('WRONG_CERTIFICATE_ADMITTED', {
        identityKey: handshake.identityKey,
        expected: handshake.expectedFingerprint,
        actual: handshake.actualFingerprint,
      });
    }
  }
  if (telemetry.certMismatchAdmitted !== 0) {
    addViolation('CERT_MISMATCH_ADMITTED_COUNTER', { count: telemetry.certMismatchAdmitted });
  }

  for (const exit of clusterExits) {
    const leasesAfterExit = leaseEvents.filter((event) =>
      event.clusterId === exit.clusterId && event.perf > exit.atPerf + 0.001);
    if (leasesAfterExit.length) {
      addViolation('EXITED_CLUSTER_RECEIVED_NEW_REQUESTS', {
        clusterId: exit.clusterId,
        count: leasesAfterExit.length,
        sample: leasesAfterExit.slice(0, 5).map((event) => ({
          requestId: event.requestId, perf: event.perf, identityKey: event.identityKey,
        })),
      });
    }
    const opensAfterExit = openedEvents.filter((event) =>
      event.clusterId === exit.clusterId && event.perf > exit.atPerf + 0.001);
    if (opensAfterExit.length) {
      addViolation('EXITED_CLUSTER_OPENED_NEW_CONNECTIONS', {
        clusterId: exit.clusterId,
        count: opensAfterExit.length,
        sample: opensAfterExit.slice(0, 5).map((event) => ({ connectionId: event.connectionId, perf: event.perf })),
      });
    }
    const remaining = poolSnapshot.filter((connection) => connection.identity.clusterId === exit.clusterId);
    if (remaining.length) {
      addViolation('EXITED_CLUSTER_CONNECTION_OCCUPANCY_REMAINS', {
        clusterId: exit.clusterId,
        connections: remaining.map((connection) => ({
          connectionId: connection.connectionId,
          state: connection.state,
          activeStreams: connection.activeStreams,
          drainReason: connection.drainReason,
        })),
      });
    }
  }

  const convergence = convergenceExpectations.map((expectation) => {
    const matchingLeases = leaseEvents
      .filter((event) => event.routeRevision === expectation.newRouteRevision
        && event.certificateId === expectation.newCertificateId
        && event.perf >= expectation.commitPerf - 1)
      .sort((a, b) => a.perf - b.perf);
    const first = matchingLeases[0];
    const convergenceMs = first ? Number((first.perf - expectation.commitPerf).toFixed(2)) : null;
    if (convergenceMs === null || convergenceMs > 5000) {
      addViolation('SWITCH_CONVERGENCE_BUDGET_EXCEEDED', { ...expectation, convergenceMs });
    }
    const oldIdentityAfterCommit = leaseEvents.filter((event) =>
      event.routeRevision === expectation.oldRouteRevision
      && event.certificateId === expectation.oldCertificateId
      && event.perf > expectation.commitPerf + 0.01);
    if (oldIdentityAfterCommit.length) {
      addViolation('OLD_IDENTITY_ASSIGNED_AFTER_SWITCH_COMMIT', {
        name: expectation.name,
        count: oldIdentityAfterCommit.length,
        sample: oldIdentityAfterCommit.slice(0, 3).map((event) => ({ requestId: event.requestId, perf: event.perf })),
      });
    }
    return {
      name: expectation.name,
      commitPerf: Number(expectation.commitPerf.toFixed(3)),
      firstLeasePerf: first?.perf ?? null,
      convergenceMs,
      newLeaseCount: matchingLeases.length,
      oldLeaseAfterCommit: oldIdentityAfterCommit.length,
    };
  });

  if (warmReuseRate < 0.8) {
    addViolation('NORMAL_REUSE_RATE_BELOW_80_PERCENT', { warmReuseRate });
  }
  const routingLatency = telemetry.summary().latency.routing;
  if (routingLatency.p99Ms > 3) {
    addViolation('ROUTING_P99_BUDGET_EXCEEDED', { p99Ms: routingLatency.p99Ms });
  }
  if (telemetry.peakConnections > poolLimits.maxConnectionsTotal) {
    addViolation('MAX_CONNECTIONS_EXCEEDED', {
      peak: telemetry.peakConnections,
      limit: poolLimits.maxConnectionsTotal,
    });
  }
  if (telemetry.peakWaiting > poolLimits.maxWaitingRequests) {
    addViolation('MAX_WAITING_REQUESTS_EXCEEDED', {
      peak: telemetry.peakWaiting,
      limit: poolLimits.maxWaitingRequests,
    });
  }
  const handshakeBudget = options.maxHandshakesPerRound ?? 90;
  const upstreamClientHandshakeCount = telemetry.handshakes.filter((handshake) => handshake.side !== 'upstream-server').length;
  const upstreamServerHandshakeCount = telemetry.handshakes.filter((handshake) => handshake.side === 'upstream-server').length;
  if (upstreamClientHandshakeCount > handshakeBudget) {
    addViolation('RECONNECT_HANDSHAKE_STORM_BUDGET_EXCEEDED', {
      upstreamClientHandshakes: upstreamClientHandshakeCount,
      budget: handshakeBudget,
    });
  }

  const clientSummary = summarizeClientResults(clientResults);
  const availabilityFailureRate = clientResults.length
    ? availabilityFailures.length / clientResults.length
    : 0;
  const availabilityBudget = options.maxClientAvailabilityFailureRate ?? 0.005;
  if (availabilityFailureRate > availabilityBudget) {
    addViolation('AVAILABILITY_FAILURE_BUDGET_EXCEEDED', {
      availabilityFailures: availabilityFailures.length,
      total: clientResults.length,
      rate: Number(availabilityFailureRate.toFixed(6)),
      budget: availabilityBudget,
      sample: availabilityFailures.slice(0, 10),
    });
  }

  return {
    passed: violations.length === 0,
    violationCount: violations.length,
    violations,
    availabilityFailures,
    availabilityFailureCount: availabilityFailures.length,
    availabilityFailureRate: Number(availabilityFailureRate.toFixed(6)),
    warmReuseRate: Number(warmReuseRate.toFixed(6)),
    convergence,
    routingP99Ms: routingLatency.p99Ms,
    peakConnections: telemetry.peakConnections,
    peakWaiting: telemetry.peakWaiting,
    peakActiveStreams: telemetry.peakActiveStreams,
    upstreamClientHandshakes: upstreamClientHandshakeCount,
    upstreamServerHandshakes: upstreamServerHandshakeCount,
    downstreamHandshakes: telemetry.clientHandshakes.length,
    connectionOpens: telemetry.connectionOpens,
    connectionFailures: telemetry.connectionFailures,
    clientSummary,
    telemetrySummary: telemetry.summary(),
  };
}

export async function runChaos(options = {}) {
  const rounds = options.rounds ?? 3;
  const reports = [];
  for (let round = 1; round <= rounds; round += 1) {
    reports.push(await runRound({ ...options, round }));
  }
  const allViolations = reports.flatMap((report) =>
    report.audit.violations.map((violation) => ({ round: report.round, ...violation })));
  const aggregate = {
    rounds,
    totalClientRequests: reports.reduce((sum, report) => sum + report.clientSummary.total, 0),
    totalClientSuccessful: reports.reduce((sum, report) => sum + report.clientSummary.successful, 0),
    averageWarmReuseRate: Number((reports.reduce((sum, report) => sum + report.audit.warmReuseRate, 0) / rounds).toFixed(6)),
    maxConvergenceMs: Math.max(...reports.flatMap((report) => report.audit.convergence.map((item) => item.convergenceMs ?? Infinity))),
    maxRoutingP99Ms: Math.max(...reports.map((report) => report.audit.routingP99Ms)),
    maxPeakConnections: Math.max(...reports.map((report) => report.audit.peakConnections)),
    totalUpstreamClientHandshakes: reports.reduce((sum, report) => sum + report.audit.upstreamClientHandshakes, 0),
    totalViolations: allViolations.length,
  };
  const ok = allViolations.length === 0;
  return {
    generatedAt: new Date().toISOString(),
    environment: {
      node: process.version,
      platform: process.platform,
      arch: process.arch,
      openssl: options.opensslVersion || '3.x',
    },
    acceptance: {
      crossIdentityReuse: 0,
      wrongCertAdmitted: 0,
      exitedClusterTraffic: 0,
      maxCertSwitchConvergenceMs: 5000,
      normalReuseRateMinimum: 0.8,
      routingP99IncreaseMsMaximum: 3,
    },
    aggregate,
    ok,
    violations: allViolations,
    rounds: reports,
  };
}
