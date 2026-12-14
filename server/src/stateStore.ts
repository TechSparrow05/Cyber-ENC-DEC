import crypto from 'node:crypto';
import { Redis } from '@upstash/redis';

export type StoreMode = 'REDIS' | 'MEMORY';

const REDIS_URL = process.env.UPSTASH_REDIS_REST_URL?.trim() || '';
const REDIS_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN?.trim() || '';

const redis: Redis | null =
  REDIS_URL && REDIS_TOKEN
    ? new Redis({ url: REDIS_URL, token: REDIS_TOKEN })
    : null;

const storeMode: StoreMode = redis ? 'REDIS' : 'MEMORY';

if (!redis) {
  console.log(
    '[StateStore] UPSTASH_REDIS_REST_URL not set — using in-memory quarantine & rate-limit store (mode = MEMORY).'
  );
} else {
  console.log('[StateStore] Connected to Upstash Redis distributed store.');
}

// In-memory fallback stores
const memQuarantine = new Map<string, number>();
const memRates = new Map<string, { count: number; expiresAt: number }>();
const memRevoked = new Map<string, number>();

function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token, 'utf8').digest('hex');
}

export function getStoreMode(): StoreMode {
  return storeMode;
}

export async function incrementRate(
  ip: string,
  windowSec = 10
): Promise<number> {
  if (redis) {
    const key = `rate:${ip}`;
    const count = await redis.incr(key);
    if (count === 1) {
      await redis.expire(key, windowSec);
    }
    return count;
  }

  const now = Date.now();
  const existing = memRates.get(ip);
  if (!existing || existing.expiresAt <= now) {
    memRates.set(ip, { count: 1, expiresAt: now + windowSec * 1000 });
    return 1;
  }
  existing.count += 1;
  return existing.count;
}

export async function setQuarantine(
  ip: string,
  ttlSec = 60
): Promise<number> {
  const unblockAt = Date.now() + ttlSec * 1000;
  if (redis) {
    await redis.set(`quarantine:${ip}`, String(unblockAt), { ex: ttlSec });
    return unblockAt;
  }

  memQuarantine.set(ip, unblockAt);
  return unblockAt;
}

export async function getQuarantine(ip: string): Promise<number | null> {
  if (redis) {
    const raw = await redis.get<string | number>(`quarantine:${ip}`);
    if (raw === null || raw === undefined) return null;
    const unblockAt = Number(raw);
    if (Number.isNaN(unblockAt) || unblockAt <= Date.now()) {
      await redis.del(`quarantine:${ip}`);
      return null;
    }
    return unblockAt;
  }

  const unblockAt = memQuarantine.get(ip);
  if (unblockAt === undefined) return null;
  if (unblockAt <= Date.now()) {
    memQuarantine.delete(ip);
    return null;
  }
  return unblockAt;
}

export async function releaseQuarantine(ip: string): Promise<boolean> {
  if (redis) {
    const deleted = await redis.del(`quarantine:${ip}`);
    await redis.del(`rate:${ip}`);
    return deleted > 0;
  }

  const existed = memQuarantine.delete(ip);
  memRates.delete(ip);
  return existed;
}

export async function listQuarantines(): Promise<
  Array<{ ip: string; remainingSec: number; blockedUntil: string }>
> {
  const now = Date.now();

  if (redis) {
    const keys = await redis.keys('quarantine:*');
    const results: Array<{
      ip: string;
      remainingSec: number;
      blockedUntil: string;
    }> = [];

    for (const key of keys) {
      const raw = await redis.get<string | number>(key);
      if (raw === null || raw === undefined) continue;
      const unblockAt = Number(raw);
      if (Number.isNaN(unblockAt) || unblockAt <= now) {
        await redis.del(key);
        continue;
      }
      results.push({
        ip: key.replace(/^quarantine:/, ''),
        remainingSec: Math.ceil((unblockAt - now) / 1000),
        blockedUntil: new Date(unblockAt).toISOString(),
      });
    }
    return results;
  }

  const list: Array<{
    ip: string;
    remainingSec: number;
    blockedUntil: string;
  }> = [];

  for (const [ip, unblockAt] of memQuarantine.entries()) {
    if (unblockAt <= now) {
      memQuarantine.delete(ip);
    } else {
      list.push({
        ip,
        remainingSec: Math.ceil((unblockAt - now) / 1000),
        blockedUntil: new Date(unblockAt).toISOString(),
      });
    }
  }
  return list;
}

export async function revokeToken(token: string): Promise<void> {
  const tokenHash = hashToken(token);
  const ttlSec = 3600;

  if (redis) {
    await redis.set(`revoked:${tokenHash}`, '1', { ex: ttlSec });
    return;
  }

  memRevoked.set(tokenHash, Date.now() + ttlSec * 1000);
}

export async function isTokenRevoked(token: string): Promise<boolean> {
  const tokenHash = hashToken(token);

  if (redis) {
    const val = await redis.get<string | number>(`revoked:${tokenHash}`);
    return val !== null && val !== undefined;
  }

  const expiresAt = memRevoked.get(tokenHash);
  if (expiresAt === undefined) return false;
  if (expiresAt <= Date.now()) {
    memRevoked.delete(tokenHash);
    return false;
  }
  return true;
}
