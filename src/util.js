import { randomUUID } from 'node:crypto';
import { URL } from 'node:url';

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, Math.max(0, ms)));

export const uuid = () => randomUUID();

export function canonicalSni(input) {
  if (typeof input !== 'string' || input.length === 0) {
    throw new TypeError('SNI must be a non-empty string');
  }
  let value = input.trim().toLowerCase();
  if (value.length === 0) throw new TypeError('SNI is empty');
  if (value.endsWith('.')) value = value.slice(0, -1);

  const wildcard = value.startsWith('*.');
  const domain = wildcard ? value.slice(2) : value;
  if (!domain || domain.includes('*')) {
    throw new TypeError(`Invalid SNI: ${input}`);
  }

  let ascii = domain;
  try {
    ascii = new URL(`https://${domain}`).hostname;
  } catch {
    ascii = domain;
  }
  ascii = ascii.toLowerCase().replace(/\.$/, '');
  if (!ascii || ascii.length > 253) throw new TypeError(`Invalid SNI: ${input}`);
  for (const label of ascii.split('.')) {
    if (!label || label.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)) {
      throw new TypeError(`Invalid SNI label in ${input}: ${label}`);
    }
  }
  return wildcard ? `*.${ascii}` : ascii;
}

export function normalizeAddress(input) {
  if (typeof input !== 'string' || input.length === 0) throw new TypeError('address is required');
  let host;
  let portText;
  if (input.startsWith('[')) {
    const match = /^\[([^\]]+)\]:(\d+)$/.exec(input);
    if (!match) throw new TypeError(`Invalid IPv6 address: ${input}`);
    host = match[1];
    portText = match[2];
  } else {
    const lastColon = input.lastIndexOf(':');
    if (lastColon <= 0) throw new TypeError(`Invalid host:port address: ${input}`);
    host = input.slice(0, lastColon);
    portText = input.slice(lastColon + 1);
  }
  const port = Number(portText);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new TypeError(`Invalid port in address: ${input}`);
  }
  return { host, port, address: `${host}:${port}` };
}

export function normalizeFingerprint(input) {
  if (typeof input !== 'string' || input.length === 0) return null;
  const hex = input.toLowerCase().replace(/^sha256:/, '').replace(/[^0-9a-f]/g, '');
  if (hex.length !== 64) {
    throw new TypeError(`Invalid SHA-256 fingerprint: ${input}`);
  }
  return `sha256:${hex}`;
}

export function fingerprintFromX509(certificate) {
  const raw = certificate?.fingerprint256 || certificate?.fingerprint || '';
  return normalizeFingerprint(raw);
}

export function nameMatchesSan(name, sanName) {
  const expected = canonicalSni(name);
  const candidate = canonicalSni(sanName);
  if (expected === candidate) return true;
  if (!candidate.startsWith('*.')) return false;
  const base = candidate.slice(2);
  const expectedLabels = expected.split('.');
  const baseLabels = base.split('.');
  return expectedLabels.length === baseLabels.length + 1
    && expectedLabels.slice(1).join('.') === base;
}

export function certificateCoversSni(certificate, sni) {
  const names = certificate?.dnsNames?.length ? certificate.dnsNames : [];
  return names.some((name) => nameMatchesSan(sni, name));
}

export function percentile(values, p) {
  if (!values || values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[index];
}

export function summarizeLatencies(values) {
  if (!values.length) {
    return { count: 0, minMs: 0, p50Ms: 0, p95Ms: 0, p99Ms: 0, maxMs: 0, meanMs: 0 };
  }
  const sum = values.reduce((total, value) => total + value, 0);
  return {
    count: values.length,
    minMs: Number(Math.min(...values).toFixed(4)),
    p50Ms: Number(percentile(values, 50).toFixed(4)),
    p95Ms: Number(percentile(values, 95).toFixed(4)),
    p99Ms: Number(percentile(values, 99).toFixed(4)),
    maxMs: Number(Math.max(...values).toFixed(4)),
    meanMs: Number((sum / values.length).toFixed(4)),
  };
}

export class Semaphore {
  constructor(maximum) {
    this.maximum = Math.max(1, maximum);
    this.active = 0;
    this.queue = [];
  }

  async acquire() {
    if (this.active < this.maximum) {
      this.active += 1;
      return this.#release();
    }
    return new Promise((resolve) => {
      this.queue.push(() => {
        this.active += 1;
        resolve(this.#release());
      });
    });
  }

  #release() {
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.active -= 1;
      const next = this.queue.shift();
      if (next) next();
    };
  }
}

export class TokenBucket {
  constructor(capacity, refillPerSecond) {
    this.capacity = capacity;
    this.refillPerSecond = refillPerSecond;
    this.tokens = capacity;
    this.last = performance.now();
  }

  #refill() {
    const now = performance.now();
    const elapsedSeconds = (now - this.last) / 1000;
    this.tokens = Math.min(this.capacity, this.tokens + elapsedSeconds * this.refillPerSecond);
    this.last = now;
  }

  async acquire() {
    for (;;) {
      this.#refill();
      if (this.tokens >= 1) {
        this.tokens -= 1;
        return;
      }
      const waitMs = ((1 - this.tokens) / this.refillPerSecond) * 1000;
      await sleep(Math.min(50, Math.max(1, waitMs)));
    }
  }
}

export class KeyedRateLimiter {
  constructor({ capacity, refillPerSecond }) {
    this.capacity = capacity;
    this.refillPerSecond = refillPerSecond;
    this.buckets = new Map();
  }

  async acquire(key) {
    let bucket = this.buckets.get(key);
    if (!bucket) {
      bucket = new TokenBucket(this.capacity, this.refillPerSecond);
      this.buckets.set(key, bucket);
    }
    await bucket.acquire();
  }
}

export function createSeededRandom(seed) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6D2B79F5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function clamp(value, minimum, maximum) {
  return Math.min(maximum, Math.max(minimum, value));
}
