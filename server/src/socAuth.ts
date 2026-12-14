import type { NextFunction, Response } from 'express';
import { getClientIp, emitTelemetry, type GuardedRequest } from './securityGuard.js';
import { isJwksConfigured, verifySupabaseJwt } from './supabaseClient.js';

export async function socAuth(
  req: GuardedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const ip = getClientIp(req);
  const authHeader = req.headers.authorization;
  const token =
    typeof authHeader === 'string' && authHeader.startsWith('Bearer ')
      ? authHeader.slice(7).trim()
      : null;

  if (!token) {
    res.status(401).json({
      status: 'UNAUTHORIZED',
      error: 'Missing Authorization Bearer token.',
    });
    return;
  }

  if (!isJwksConfigured()) {
    res.status(503).json({
      status: 'UNAVAILABLE',
      error: 'SUPABASE_JWKS_URL is not configured on the gateway.',
    });
    return;
  }

  try {
    req.authUser = await verifySupabaseJwt(token);
    next();
  } catch {
    emitTelemetry(
      'WARN',
      'STAGE_03_SOC_AUTH',
      ip,
      'Rejected unauthorized /api/soc/* request (invalid JWKS token)',
      75,
      'REVOKED_JWT'
    );
    res.status(401).json({
      status: 'UNAUTHORIZED',
      error: 'Invalid or expired Supabase Auth JWT.',
    });
  }
}
