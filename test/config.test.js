import test from 'node:test';
import assert from 'node:assert/strict';
import { ConfigStore, buildIdentityKey } from '../src/config.js';
import { canonicalSni, nameMatchesSan, percentile } from '../src/util.js';

const batch = (overrides = {}) => ({
  revision: 1,
  id: 'base',
  certificates: [
    { id: 'cert-a', fingerprintSha256: `sha256:${'a'.repeat(64)}`, dnsNames: ['a.example.test', 'shared.example.test'] },
    { id: 'cert-b', fingerprintSha256: `sha256:${'b'.repeat(64)}`, dnsNames: ['b.example.test'] },
  ],
  clusters: [
    { clusterId: 'cluster-a', active: true, endpoint: '127.0.0.1:10001', epoch: 1 },
    { clusterId: 'cluster-b', active: true, endpoint: '127.0.0.1:10002', epoch: 1 },
  ],
  routes: [
    { id: 'route-a', sni: 'a.example.test', clusterId: 'cluster-a', tenantId: 'tenant-a', certificateId: 'cert-a', routeRevision: 'a-r1' },
    { id: 'route-b', sni: '*.example.test', clusterId: 'cluster-b', tenantId: 'tenant-b', certificateId: 'cert-b', routeRevision: 'b-r1' },
    { id: 'route-exact-b', sni: 'b.example.test', clusterId: 'cluster-b', tenantId: 'tenant-b', certificateId: 'cert-b', routeRevision: 'b-exact' },
  ],
  ...overrides,
});

test('canonicalizes SNI case, trailing dot and IDNA', () => {
  assert.equal(canonicalSni('A.Example.TEST.'), 'a.example.test');
  assert.equal(canonicalSni('BÜCHER.example'), 'xn--bcher-kva.example');
  assert.equal(canonicalSni('*.Example.COM'), '*.example.com');
  assert.throws(() => canonicalSni('bad..example'), /Invalid SNI/);
});

test('wildcard SAN matching remains one leftmost label', () => {
  assert.equal(nameMatchesSan('a.example.test', '*.example.test'), true);
  assert.equal(nameMatchesSan('a.b.example.test', '*.example.test'), false);
  assert.equal(nameMatchesSan('example.test', '*.example.test'), false);
  assert.equal(nameMatchesSan('shared.example.test', 'shared.example.test'), true);
});

test('exact route has priority over wildcard and wildcard selects one label', () => {
  const store = new ConfigStore(batch());
  const exact = store.resolveRoute('b.example.test');
  assert.equal(exact.route.id, 'route-exact-b');
  const wildcard = store.resolveRoute('c.example.test');
  assert.equal(wildcard.route.id, 'route-b');
  assert.equal(wildcard.matchType, 'wildcard');
  assert.throws(() => store.resolveRoute('a.b.example.test'), { code: 'ROUTE_NOT_FOUND' });
});

test('applies monotonic revisions and ignores late stale batches', () => {
  const store = new ConfigStore(batch({ revision: 1 }));
  const newer = store.commit(batch({
    revision: 3,
    id: 'newer',
    routes: [
      { id: 'route-a', sni: 'a.example.test', clusterId: 'cluster-a', tenantId: 'tenant-a', certificateId: 'cert-a', routeRevision: 'a-r3' },
    ],
  }));
  assert.equal(newer.applied, true);
  assert.equal(store.resolveIdentity('a.example.test').routeRevision, 'a-r3');

  const stale = store.commit(batch({
    revision: 2,
    id: 'late',
    routes: [
      { id: 'route-a', sni: 'a.example.test', clusterId: 'cluster-a', tenantId: 'tenant-a', certificateId: 'cert-a', routeRevision: 'a-r2' },
    ],
  }));
  assert.equal(stale.applied, false);
  assert.equal(stale.reason, 'STALE_REVISION');
  assert.equal(store.resolveIdentity('a.example.test').routeRevision, 'a-r3');
});

test('identity key contains every isolation dimension and SAN overlap does not collapse keys', () => {
  const store = new ConfigStore(batch());
  const a = store.resolveIdentity('a.example.test');
  const b = store.resolveIdentity('b.example.test');
  assert.notEqual(a.key, b.key);
  assert.match(a.key, /tenant-a/);
  assert.match(a.key, /cluster-a/);
  assert.match(a.key, /a-r1/);
  assert.match(a.key, /cert-a/);
  assert.equal(b.routeRevision, 'b-exact');

  const next = store.commit(batch({
    revision: 2,
    routes: [
      { id: 'route-a', sni: 'a.example.test', clusterId: 'cluster-a', tenantId: 'tenant-a', certificateId: 'cert-a', routeRevision: 'a-r2' },
    ],
  }));
  assert.equal(next.applied, true);
  const a2 = store.resolveIdentity('a.example.test');
  assert.notEqual(a.key, a2.key);
  assert.equal(store.isIdentityCurrent(a), false);
  assert.equal(store.isIdentityCurrent(a2), true);
  assert.equal(buildIdentityKey(a).split('\u001f').length, 9);
});

test('inactive cluster and missing certificate are explicit resolution errors', () => {
  const store = new ConfigStore(batch({
    revision: 2,
    clusters: [
      { clusterId: 'cluster-a', active: false, endpoint: '127.0.0.1:10001', epoch: 2 },
    ],
  }));
  assert.throws(() => store.resolveIdentity('a.example.test'), { code: 'CLUSTER_INACTIVE' });
  const broken = new ConfigStore(batch({
    revision: 2,
    routes: [
      { id: 'route-a', sni: 'a.example.test', clusterId: 'cluster-a', tenantId: 'tenant-a', certificateId: 'missing', routeRevision: 'a-r2' },
    ],
  }));
  assert.throws(() => broken.resolveIdentity('a.example.test'), { code: 'CERTIFICATE_NOT_FOUND' });
});

test('route resolution p99 stays far below 3 milliseconds', () => {
  const store = new ConfigStore(batch());
  const samples = [];
  for (let index = 0; index < 20000; index += 1) {
    const start = performance.now();
    store.resolveIdentity(index % 2 === 0 ? 'a.example.test' : 'b.example.test');
    samples.push(performance.now() - start);
  }
  assert.ok(percentile(samples, 99) < 3);
});
