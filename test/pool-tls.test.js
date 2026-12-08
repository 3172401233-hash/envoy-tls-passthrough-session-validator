import test from 'node:test';
import assert from 'node:assert/strict';
import { CertFactory } from '../src/cert-factory.js';
import { ConfigStore } from '../src/config.js';
import { IdentityPool } from '../src/pool.js';
import { Telemetry } from '../src/telemetry.js';
import { UpstreamFleet } from '../src/upstream-fleet.js';
import { sleep } from '../src/util.js';

async function waitFor(predicate, timeoutMs = 3000) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (await predicate()) return;
    await sleep(10);
  }
  throw new Error('waitFor condition timed out');
}

function certificateMetadata(certificate) {
  return {
    id: certificate.id,
    fingerprintSha256: certificate.fingerprintSha256,
    dnsNames: certificate.dnsNames,
  };
}

async function setupPool({
  dnsNames = ['a.example.test'],
  certId = 'cert-a',
  limits = {},
  clusterId = 'cluster-a',
  routeRevision = 'a-r1',
  certificateOverride = null,
} = {}) {
  const telemetry = new Telemetry();
  const factory = await CertFactory.create();
  const actualCertificate = await factory.issueLeaf({ id: certId, dnsNames });
  const fleet = new UpstreamFleet({ telemetry });
  const cluster = await fleet.createCluster({ clusterId, certMaterial: actualCertificate });
  const expectedCertificate = certificateOverride || certificateMetadata(actualCertificate);
  const batch = {
    revision: 1,
    certificates: [expectedCertificate],
    clusters: [{ clusterId, active: true, endpoint: cluster.endpoint, epoch: 1 }],
    routes: [{
      id: 'route-a',
      sni: 'a.example.test',
      clusterId,
      tenantId: 'tenant-a',
      certificateId: expectedCertificate.id,
      routeRevision,
    }],
  };
  const config = new ConfigStore(batch);
  const pool = new IdentityPool({
    config,
    telemetry,
    caPem: factory.caPem,
    limits: { connectTimeoutMs: 3000, drainTimeoutMs: 2000, ...limits },
  });
  const identity = config.resolveIdentity('a.example.test');
  return { telemetry, factory, actualCertificate, fleet, cluster, config, pool, identity };
}

test('pool reuses one real TLS/HTTP-2 connection only after full identity match', async () => {
  const env = await setupPool();
  try {
    const first = await env.pool.acquire(env.identity);
    assert.equal(first.reused, false);
    assert.equal(first.connection.actualFingerprint, env.actualCertificate.fingerprintSha256);
    const connectionId = first.connection.id;
    first.release();

    await sleep(20);
    const second = await env.pool.acquire(env.identity);
    assert.equal(second.reused, true);
    assert.equal(second.connection.id, connectionId);
    second.release();

    const clientHandshakes = env.telemetry.handshakes.filter((item) => item.side !== 'upstream-server');
    assert.equal(clientHandshakes.length, 1);
    assert.equal(clientHandshakes[0].alpn, 'h2');
    assert.equal(clientHandshakes[0].admitted, true);
    assert.equal(clientHandshakes[0].actualFingerprint, env.actualCertificate.fingerprintSha256);
  } finally {
    await env.pool.close();
    await env.fleet.close();
  }
});

test('same address and overlapping SAN never collapse SNI, tenant, cluster or route version keys', async () => {
  const telemetry = new Telemetry();
  const factory = await CertFactory.create();
  const sharedCertificate = await factory.issueLeaf({
    id: 'cert-shared',
    dnsNames: ['a.example.test', 'b.example.test', 'shared.example.test'],
  });
  const fleet = new UpstreamFleet({ telemetry });
  const sharedCluster = await fleet.createCluster({
    clusterId: 'cluster-shared',
    certMaterial: sharedCertificate,
  });
  const config = new ConfigStore({
    revision: 1,
    certificates: [certificateMetadata(sharedCertificate)],
    clusters: [
      { clusterId: 'cluster-a', active: true, endpoint: sharedCluster.endpoint, epoch: 1 },
      { clusterId: 'cluster-b', active: true, endpoint: sharedCluster.endpoint, epoch: 1 },
    ],
    routes: [
      { id: 'route-a', sni: 'a.example.test', clusterId: 'cluster-a', tenantId: 'tenant-a', certificateId: sharedCertificate.id, routeRevision: 'a-r1' },
      { id: 'route-b', sni: 'b.example.test', clusterId: 'cluster-b', tenantId: 'tenant-b', certificateId: sharedCertificate.id, routeRevision: 'b-r1' },
    ],
  });
  const pool = new IdentityPool({ config, telemetry, caPem: factory.caPem, limits: { maxConnectionsPerIdentity: 2 } });
  try {
    const identityA = config.resolveIdentity('a.example.test');
    const identityB = config.resolveIdentity('b.example.test');
    assert.notEqual(identityA.key, identityB.key);

    const leaseA = await pool.acquire(identityA);
    const leaseB = await pool.acquire(identityB);
    assert.notEqual(leaseA.connection.id, leaseB.connection.id);
    leaseA.release();
    leaseB.release();

    await waitFor(() => telemetry.handshakes.filter((item) => item.side === 'upstream-server').length === 2);
    const serverHandshakes = telemetry.handshakes.filter((item) => item.side === 'upstream-server');
    assert.equal(serverHandshakes.length, 2);
    assert.deepEqual(serverHandshakes.map((item) => item.servername).sort(), ['a.example.test', 'b.example.test']);

    config.commit({
      revision: 2,
      certificates: [certificateMetadata(sharedCertificate)],
      clusters: [{ clusterId: 'cluster-a', active: true, endpoint: sharedCluster.endpoint, epoch: 2 }],
      routes: [{ id: 'route-a', sni: 'a.example.test', clusterId: 'cluster-a', tenantId: 'tenant-a', certificateId: sharedCertificate.id, routeRevision: 'a-r2' }],
    });
    await waitFor(() => telemetry.poolEvents.some((event) => event.type === 'pool.closed' && event.identityKey === identityA.key));

    const identityA2 = config.resolveIdentity('a.example.test');
    const leaseA2 = await pool.acquire(identityA2);
    assert.equal(leaseA2.reused, false);
    assert.notEqual(leaseA2.connection.id, leaseA.connection.id);
    assert.equal(leaseA2.connection.identity.routeRevision, 'a-r2');
    leaseA2.release();
  } finally {
    await pool.close();
    await fleet.close();
  }
});

test('wrong pinned certificate fingerprint is rejected and never occupies the pool', async () => {
  const telemetry = new Telemetry();
  const factory = await CertFactory.create();
  const actualCertificate = await factory.issueLeaf({ id: 'cert-actual', dnsNames: ['a.example.test'] });
  const wrongCertificate = await factory.issueLeaf({ id: 'cert-wrong-metadata', dnsNames: ['a.example.test'] });
  const fleet = new UpstreamFleet({ telemetry });
  const cluster = await fleet.createCluster({ clusterId: 'cluster-a', certMaterial: actualCertificate });
  const config = new ConfigStore({
    revision: 1,
    certificates: [{
      id: 'cert-expected',
      fingerprintSha256: wrongCertificate.fingerprintSha256,
      dnsNames: ['a.example.test'],
    }],
    clusters: [{ clusterId: 'cluster-a', active: true, endpoint: cluster.endpoint, epoch: 1 }],
    routes: [{ id: 'route-a', sni: 'a.example.test', clusterId: 'cluster-a', tenantId: 'tenant-a', certificateId: 'cert-expected', routeRevision: 'a-r1' }],
  });
  const pool = new IdentityPool({ config, telemetry, caPem: factory.caPem });
  try {
    const identity = config.resolveIdentity('a.example.test');
    await assert.rejects(
      pool.acquire(identity),
      (error) => /fingerprint mismatch|SHA-256 mismatch|CERTIFICATE_MISMATCH/i.test(`${error.code || ''} ${error.message}`),
    );
    assert.equal(pool.distribution().length, 0);
    assert.equal(telemetry.certMismatchAdmitted, 0);
    const clientHandshake = telemetry.handshakes.filter((item) => item.side !== 'upstream-server').at(-1);
    assert.equal(clientHandshake.admitted, false);
  } finally {
    await pool.close();
    await fleet.close();
  }
});

test('upstream GOAWAY drains the old connection and replacement uses same identity', async () => {
  const env = await setupPool({ limits: { maxStreamsPerConnection: 128 } });
  try {
    const first = await env.pool.acquire(env.identity);
    const connectionId = first.connection.id;
    first.release();
    await sleep(20);

    env.fleet.sendGoAway('cluster-a');
    await waitFor(() => telemetryPoolClosed(env.telemetry, connectionId));

    const replacement = await env.pool.acquire(env.identity);
    assert.notEqual(replacement.connection.id, connectionId);
    assert.equal(replacement.connection.state, 'available');
    replacement.release();
    assert.equal(env.telemetry.handshakes.filter((item) => item.side !== 'upstream-server').length, 2);
  } finally {
    await env.pool.close();
    await env.fleet.close();
  }
});

test('waiting requests and connections are bounded and queued requests still drain', async () => {
  const env = await setupPool({
    limits: {
      maxConnectionsTotal: 4,
      maxConnectionsPerIdentity: 1,
      maxStreamsPerConnection: 1,
      maxWaitingRequests: 5,
      maxHandshakes: 2,
    },
  });
  try {
    const held = await env.pool.acquire(env.identity);
    const outcomes = [];
    const promises = [];
    for (let index = 0; index < 8; index += 1) {
      promises.push(env.pool.acquire(env.identity)
        .then((lease) => {
          outcomes.push('lease');
          lease.release();
        })
        .catch((error) => outcomes.push(error.code)));
    }
    await sleep(120);
    assert.equal(env.telemetry.peakWaiting, 5);
    assert.equal(env.pool.stats.connections, 1);

    held.release();
    await Promise.all(promises);
    assert.equal(outcomes.filter((outcome) => outcome === 'lease').length, 5);
    assert.equal(outcomes.filter((outcome) => outcome === 'POOL_WAIT_LIMIT').length, 3);
    await waitFor(() => env.pool.stats.activeStreams === 0);
  } finally {
    await env.pool.close();
    await env.fleet.close();
  }
});

function telemetryPoolClosed(telemetry, connectionId) {
  return telemetry.poolEvents.some((event) => event.type === 'pool.closed' && event.connectionId === connectionId);
}
