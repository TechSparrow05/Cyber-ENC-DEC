import { EventEmitter } from 'node:events';
import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { verifyTestJwt } from './cryptoEngine.js';
import {
  getQuarantine,
  incrementRate,
  isTokenRevoked,
  listQuarantines,
  releaseQuarantine,
  revokeToken as storeRevokeToken,
  setQuarantine,
} from './stateStore.js';
import {
  isJwksConfigured,
  verifySupabaseJwt,
  type VerifiedJwtUser,
} from './supabaseClient.js';

export type TelemetryLevel = 'SECURE' | 'WARN' | 'ISOLATED';
export type ThreatVector =
  | 'SQLI'
  | 'XSS'
  | 'RATE_BURST'
  | 'REVOKED_JWT'
  | 'PATH_TRAVERSAL'
  | 'NONE';

export interface TelemetryEvent {
  id: string;
  timestamp: string;
  level: TelemetryLevel;
  stage: string;
  ip: string;
  detail: string;
  riskScore: number;
  vector: ThreatVector;
  attackPhase?: string | null;
  nodeId?: string | null;
  nodeLabel?: string | null;
  evidence?: Record<string, unknown> | null;
}

export function broadcastSseEvent(eventName: string, data: unknown): void {
  telemetryBus.emit('sse', { eventName, data });
}

export interface GuardedRequest extends Request {
  authUser?: VerifiedJwtUser;
}

export const telemetryBus = new EventEmitter();

let mitigated24hCount = 1428;

const RATE_WINDOW_SEC = 10;
const RATE_WARN_MAX = 25;
const RATE_ISOLATE_MAX = 35;
const QUARANTINE_TTL_SEC = 60;

const THREAT_SIGNATURES: { vector: ThreatVector; regex: RegExp }[] = [
  {
    vector: 'SQLI',
    regex:
      /(\bUNION\b\s+\bSELECT\b|\bSELECT\b\s+.*\bFROM\b|\bDROP\b\s+\bTABLE\b|\bINSERT\b\s+\bINTO\b|\bOR\b\s+1\s*=\s*1|--\s|;\s*SHUTDOWN)/i,
  },
  {
    vector: 'XSS',
    regex: /(<script\b[^>]*>|javascript:|onerror\s*=|onload\s*=|<iframe\b)/i,
  },
  {
    vector: 'PATH_TRAVERSAL',
    regex: /(\.\.[/\\]{1,2}|%2e%2e%2f|%2e%2e\/|\.\.%2f)/i,
  },
];

export function getClientIp(req: Request): string {
  const forwarded = req.headers['x-forwarded-for'];
  const raw =
    typeof forwarded === 'string'
      ? forwarded.split(',')[0].trim()
      : req.ip || req.socket.remoteAddress || '127.0.0.1';

  if (raw === '::1' || raw === '::ffff:127.0.0.1') {
    return '127.0.0.1';
  }
  return raw.replace(/^::ffff:/, '');
}

export function emitTelemetry(
  level: TelemetryLevel,
  stage: string,
  ip: string,
  detail: string,
  riskScore: number,
  vector: ThreatVector = 'NONE',
  extra?: {
    attackPhase?: string | null;
    nodeId?: string | null;
    nodeLabel?: string | null;
    evidence?: Record<string, unknown> | null;
  }
): TelemetryEvent {
  if (level === 'ISOLATED') {
    mitigated24hCount += 1;
  }
  const event: TelemetryEvent = {
    id: crypto.randomUUID().slice(0, 8),
    timestamp: new Date().toISOString(),
    level,
    stage,
    ip,
    detail,
    riskScore,
    vector,
    attackPhase: extra?.attackPhase ?? null,
    nodeId: extra?.nodeId ?? null,
    nodeLabel: extra?.nodeLabel ?? null,
    evidence: extra?.evidence ?? null,
  };
  telemetryBus.emit('telemetry', event);
  return event;
}

export async function revokeToken(token: string): Promise<void> {
  await storeRevokeToken(token);
}

export async function clearQuarantine(ip: string): Promise<boolean> {
  return releaseQuarantine(ip);
}

export async function getQuarantineCount(): Promise<number> {
  const list = await listQuarantines();
  return list.length;
}

export async function getActiveQuarantines() {
  return listQuarantines();
}

export function getMitigated24hCount(): number {
  return mitigated24hCount;
}

export async function securityGuard(
  req: GuardedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const ip = getClientIp(req);

  // 1. Check active distributed quarantine
  const unblockAt = await getQuarantine(ip);
  if (unblockAt !== null) {
    emitTelemetry(
      'ISOLATED',
      'STAGE_03_ISOLATION',
      ip,
      `Blocked quarantined IP on ${req.method} ${req.originalUrl}`,
      100,
      'RATE_BURST'
    );
    res.status(403).json({
      status: 'ISOLATED',
      vector: 'RATE_BURST',
      riskScore: 100,
      breakdown: ['ACTIVE_QUARANTINE (+100)'],
      blockedUntil: new Date(unblockAt).toISOString(),
      reason: 'Client IP is quarantined for 60s due to prior threat event.',
    });
    return;
  }

  // 2. Check revoked Bearer tokens & verify JWT
  const authHeader = req.headers.authorization;
  const bearerToken =
    typeof authHeader === 'string' && authHeader.startsWith('Bearer ')
      ? authHeader.slice(7).trim()
      : null;

  if (bearerToken) {
    if (await isTokenRevoked(bearerToken)) {
      emitTelemetry(
        'WARN',
        'STAGE_03_ISOLATION',
        ip,
        'Rejected revoked Bearer token',
        85,
        'REVOKED_JWT'
      );
      res.status(401).json({
        status: 'REVOKED',
        vector: 'REVOKED_JWT',
        riskScore: 85,
        breakdown: ['REVOKED_BEARER_TOKEN (+85)'],
        blockedUntil: null,
        error: 'Session token revoked.',
      });
      return;
    }

    try {
      req.authUser = await verifyTestJwt(bearerToken);
    } catch {
      if (isJwksConfigured()) {
        try {
          req.authUser = await verifySupabaseJwt(bearerToken);
        } catch {
          emitTelemetry(
            'WARN',
            'STAGE_03_AUTH',
            ip,
            'Rejected invalid or expired JWT',
            75,
            'REVOKED_JWT'
          );
          res.status(401).json({
            status: 'REVOKED',
            vector: 'REVOKED_JWT',
            riskScore: 75,
            breakdown: ['INVALID_OR_EXPIRED_JWT (+75)'],
            blockedUntil: null,
            error: 'Invalid or expired JWT.',
          });
          return;
        }
      }
    }
  }

  // 3. Distributed burst rate tracking + payload signature inspection
  let riskScore = 0;
  const breakdown: string[] = [];
  let primaryVector: ThreatVector = 'NONE';

  const hitCount = await incrementRate(ip, RATE_WINDOW_SEC);
  if (hitCount > RATE_ISOLATE_MAX) {
    riskScore += 100;
    primaryVector = 'RATE_BURST';
    breakdown.push(`RATE_BURST_CRITICAL (${hitCount}/10s: +100)`);
  } else if (hitCount > RATE_WARN_MAX) {
    riskScore += 70;
    primaryVector = 'RATE_BURST';
    breakdown.push(`RATE_BURST_WARN (${hitCount}/10s: +70)`);
  }

  const bodyText =
    req.body && typeof req.body === 'object' ? JSON.stringify(req.body) : '';
  let decodedUrl = req.originalUrl;
  try {
    decodedUrl = decodeURIComponent(req.originalUrl);
  } catch {
    // Keep raw URL if malformed percent-encoding is present
  }
  const inspectionTarget = `${req.originalUrl} ${decodedUrl} ${bodyText}`;

  for (const sig of THREAT_SIGNATURES) {
    if (sig.regex.test(inspectionTarget)) {
      riskScore += 100;
      primaryVector = sig.vector;
      breakdown.push(`${sig.vector}_SIGNATURE (+100)`);
    }
  }

  // 4. Quarantine on riskScore >= 100
  if (riskScore >= 100) {
    const blockedUntilTs = await setQuarantine(ip, QUARANTINE_TTL_SEC);
    if (bearerToken) {
      await storeRevokeToken(bearerToken);
    }
    const reason = breakdown.join(' | ');
    emitTelemetry(
      'ISOLATED',
      'STAGE_02_DETECTION',
      ip,
      `Blocked ${primaryVector} on ${req.originalUrl}; IP quarantined 60s`,
      riskScore,
      primaryVector
    );
    res.status(403).json({
      status: 'ISOLATED',
      vector: primaryVector,
      riskScore,
      breakdown,
      blockedUntil: new Date(blockedUntilTs).toISOString(),
      reason,
    });
    return;
  }

  // 5. Clean or warning pass-through
  if (riskScore > 0) {
    emitTelemetry(
      'WARN',
      'STAGE_01_MONITORING',
      ip,
      `Elevated burst rate (${breakdown.join(', ')}) on ${req.originalUrl}`,
      riskScore,
      primaryVector
    );
  } else {
    emitTelemetry(
      'SECURE',
      'STAGE_01_MONITORING',
      ip,
      `Verified ${req.method} ${req.originalUrl}`,
      0,
      'NONE'
    );
  }

  next();
}
