import test from 'node:test';
import assert from 'node:assert/strict';
import { runChaos } from '../src/chaos.js';

test('quick real TLS/HTTP-2 chaos round has zero identity, certificate and truncation violations', async () => {
  const report = await runChaos({
    rounds: 1,
    timeScale: 0.25,
    concurrency: 16,
    warmRequests: 48,
    tailMs: 250,
    maxHandshakesPerRound: 80,
    maxClientAvailabilityFailureRate: 0.02,
    seed: 72013,
  });

  assert.equal(report.ok, true, JSON.stringify(report.violations.slice(0, 10), null, 2));
  const round = report.rounds[0];
  assert.equal(round.audit.violationCount, 0);
  assert.ok(round.audit.warmReuseRate >= 0.8, `warm reuse ${round.audit.warmReuseRate}`);
  for (const convergence of round.audit.convergence) {
    assert.notEqual(convergence.convergenceMs, null);
    assert.ok(convergence.convergenceMs <= 5000, `${convergence.name}: ${convergence.convergenceMs}ms`);
    assert.equal(convergence.oldLeaseAfterCommit, 0);
  }
  assert.ok(round.audit.routingP99Ms <= 3);
  assert.ok(round.audit.peakConnections <= 24);
  assert.ok(round.audit.upstreamClientHandshakes <= 80);
  assert.equal(round.audit.clientSummary.complete, round.audit.clientSummary.total);
  assert.equal(round.audit.availabilityFailureCount, 0);
  assert.ok(round.clientSummary.successRate >= 0.99);
}, { timeout: 45000 });
