#!/usr/bin/env node
import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runChaos } from '../src/chaos.js';

function parseArgs(argv) {
  const args = { rounds: 3, concurrency: 48, timeScale: 1, output: 'artifacts/chaos-report.json' };
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === '--rounds') args.rounds = Number(argv[++index]);
    else if (argument === '--concurrency') args.concurrency = Number(argv[++index]);
    else if (argument === '--time-scale') args.timeScale = Number(argv[++index]);
    else if (argument === '--output') args.output = argv[++index];
    else if (argument === '--seed') args.seed = Number(argv[++index]);
    else if (argument === '--quick') {
      args.rounds = 1;
      args.concurrency = 24;
      args.timeScale = 0.35;
      args.warmRequests = 64;
      args.tailMs = 300;
      args.maxHandshakesPerRound = 80;
      args.output = 'artifacts/chaos-quick.json';
    } else if (argument === '--help' || argument === '-h') {
      console.log('Usage: node scripts/chaos.mjs [--rounds N] [--concurrency N] [--time-scale X] [--output PATH] [--quick]');
      process.exit(0);
    }
  }
  return args;
}

const args = parseArgs(process.argv.slice(2));
const outputPath = resolve(process.cwd(), args.output);
const report = await runChaos(args);
await mkdir(dirname(outputPath), { recursive: true });
await writeFile(outputPath, `${JSON.stringify(report, null, 2)}\n`, 'utf8');

console.log(`Chaos report: ${outputPath}`);
console.log(`Rounds: ${report.aggregate.rounds}; client requests: ${report.aggregate.totalClientRequests}; successful: ${report.aggregate.totalClientSuccessful}`);
console.log(`Warm reuse avg: ${(report.aggregate.averageWarmReuseRate * 100).toFixed(2)}%; max convergence: ${report.aggregate.maxConvergenceMs} ms; max routing P99: ${report.aggregate.maxRoutingP99Ms} ms`);
console.log(`Peak connections max: ${report.aggregate.maxPeakConnections}; upstream handshakes: ${report.aggregate.totalUpstreamClientHandshakes}; violations: ${report.aggregate.totalViolations}`);
if (!report.ok) {
  for (const violation of report.violations.slice(0, 20)) {
    console.error(`VIOLATION round=${violation.round} ${violation.code}: ${JSON.stringify(violation.details).slice(0, 500)}`);
  }
  process.exitCode = 1;
}
