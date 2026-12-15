import 'dotenv/config';
import { createClient, type SupabaseClient } from '@supabase/supabase-js';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import type { TelemetryEvent } from './securityGuard.js';

const SUPABASE_URL = process.env.SUPABASE_URL?.trim() || '';
const SUPABASE_SECRET_KEY = process.env.SUPABASE_SECRET_KEY?.trim() || '';
const SUPABASE_JWKS_URL =
  process.env.SUPABASE_JWKS_URL?.trim() ||
  (SUPABASE_URL ? `${SUPABASE_URL}/auth/v1/.well-known/jwks.json` : '');

export let supabaseAdmin: SupabaseClient | null = null;
if (SUPABASE_URL && SUPABASE_SECRET_KEY) {
  supabaseAdmin = createClient(SUPABASE_URL, SUPABASE_SECRET_KEY, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
    },
  });
}

const jwks = SUPABASE_JWKS_URL
  ? createRemoteJWKSet(new URL(SUPABASE_JWKS_URL))
  : null;

export function isSupabaseConfigured(): boolean {
  return Boolean(supabaseAdmin);
}

export function isJwksConfigured(): boolean {
  return Boolean(jwks);
}

export interface VerifiedJwtUser {
  sub: string;
  email?: string;
}

export async function verifySupabaseJwt(
  token: string
): Promise<VerifiedJwtUser> {
  if (!jwks) {
    throw new Error('SUPABASE_JWKS_URL is not configured.');
  }
  const { payload } = await jwtVerify(token, jwks);
  return {
    sub: String(payload.sub || 'unknown'),
    email: typeof payload.email === 'string' ? payload.email : undefined,
  };
}

export interface AuditInsertPayload {
  referenceId: string;
  fullName: string;
  email: string;
  org: string;
  scopes: string[];
  notes: string;
  receivedAt: string;
  status?: string;
}

export async function persistAuditRecord(
  record: AuditInsertPayload
): Promise<boolean> {
  if (!supabaseAdmin) return false;
  try {
    const { error } = await supabaseAdmin.from('audit_requests').insert({
      reference_id: record.referenceId,
      full_name: record.fullName,
      email: record.email,
      organization: record.org,
      scopes: record.scopes,
      notes: record.notes,
      status: record.status ?? 'NEW',
      created_at: record.receivedAt,
    });
    if (error) {
      console.warn('[Supabase] audit_requests insert skipped:', error.message);
      return false;
    }
    return true;
  } catch (err) {
    console.warn('[Supabase] audit_requests insert error:', err);
    return false;
  }
}

export async function persistTelemetryEvent(
  event: TelemetryEvent
): Promise<boolean> {
  if (!supabaseAdmin) return false;
  try {
    const { error } = await supabaseAdmin.from('security_events').insert({
      event_id: event.id,
      level: event.level,
      stage: event.stage,
      client_ip: event.ip,
      detail: event.detail,
      risk_score: event.riskScore,
      attack_phase: event.attackPhase ?? null,
      node_id: event.nodeId ?? null,
      node_label: event.nodeLabel ?? null,
      evidence: event.evidence ?? null,
      created_at: event.timestamp,
    });
    if (error) {
      console.warn(
        `[Supabase] security_events insert failed (${error.message}); using in-memory fallback.`
      );
      return false;
    }
    return true;
  } catch (err) {
    console.warn(
      `[Supabase] security_events insert error: ${err instanceof Error ? err.message : String(err)}`
    );
    return false;
  }
}

// =========================================================================
// BURN-AFTER-READING SECRETS (Supabase + In-Memory Fallback)
// =========================================================================

export interface BurnSecretRow {
  id: string;
  created_at: string;
  expires_at: string;
  ciphertext: string;
  iv: string;
  auth_tag: string;
}

const memoryBurnSecrets = new Map<string, BurnSecretRow>();

export async function insertBurnSecret(
  row: BurnSecretRow
): Promise<boolean> {
  memoryBurnSecrets.set(row.id, row);
  if (!supabaseAdmin) return false;
  try {
    const { error } = await supabaseAdmin.from('burn_secrets').insert(row);
    if (error) {
      console.warn('[Supabase] burn_secrets insert fallback:', error.message);
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export async function consumeBurnSecret(
  id: string
): Promise<BurnSecretRow | null> {
  if (supabaseAdmin) {
    try {
      const { data, error } = await supabaseAdmin
        .from('burn_secrets')
        .delete()
        .eq('id', id)
        .select('*')
        .maybeSingle();

      if (!error && data) {
        memoryBurnSecrets.delete(id);
        return data as BurnSecretRow;
      }
    } catch {
      // Fall through to in-memory store
    }
  }

  const memRow = memoryBurnSecrets.get(id) ?? null;
  if (memRow) {
    memoryBurnSecrets.delete(id);
  }
  return memRow;
}

// =========================================================================
// SOC ADMIN QUERIES (Supabase + In-Memory Fallback)
// =========================================================================

export async function fetchSecurityEvents(
  fallbackEvents: TelemetryEvent[],
  levelFilter?: string
) {
  if (supabaseAdmin) {
    try {
      let query = supabaseAdmin
        .from('security_events')
        .select('*')
        .order('created_at', { ascending: false })
        .limit(100);

      if (levelFilter && levelFilter !== 'ALL') {
        query = query.eq('level', levelFilter);
      }

      const { data, error } = await query;
      if (!error && Array.isArray(data)) {
        return data;
      }
    } catch {
      // Fallback to in-memory
    }
  }

  const list = [...fallbackEvents]
    .reverse()
    .filter((e) => !levelFilter || levelFilter === 'ALL' || e.level === levelFilter)
    .slice(0, 100)
    .map((e, idx) => ({
      id: idx + 1,
      event_id: e.id,
      level: e.level,
      stage: e.stage,
      client_ip: e.ip,
      detail: e.detail,
      risk_score: e.riskScore,
      created_at: e.timestamp,
    }));

  return list;
}

export async function fetchAuditRequests(
  fallbackAudits: {
    id: string;
    referenceId: string;
    fullName: string;
    email: string;
    org: string;
    scopes: string[];
    notes: string;
    status: string;
    receivedAt: string;
  }[]
) {
  if (supabaseAdmin) {
    try {
      const { data, error } = await supabaseAdmin
        .from('audit_requests')
        .select('*')
        .order('created_at', { ascending: false });
      if (!error && Array.isArray(data)) {
        return data;
      }
    } catch {
      // Fallback
    }
  }

  return [...fallbackAudits].reverse().map((a) => ({
    id: a.id,
    reference_id: a.referenceId,
    full_name: a.fullName,
    email: a.email,
    organization: a.org,
    scopes: a.scopes,
    notes: a.notes,
    status: a.status,
    created_at: a.receivedAt,
  }));
}

export async function updateAuditStatus(
  id: string,
  status: string,
  fallbackAudits: { id: string; referenceId: string; status: string }[]
): Promise<boolean> {
  const local = fallbackAudits.find(
    (a) => String(a.id) === String(id) || a.referenceId === id
  );
  if (local) {
    local.status = status;
  }

  if (supabaseAdmin) {
    try {
      const { error } = await supabaseAdmin
        .from('audit_requests')
        .update({ status })
        .eq('id', id);
      if (!error) return true;
    } catch {
      // Ignore and check local
    }
  }

  return Boolean(local);
}
