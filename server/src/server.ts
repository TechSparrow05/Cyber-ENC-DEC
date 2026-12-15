import 'dotenv/config';
import crypto from 'node:crypto';
import cors from 'cors';
import express, { type Request, type Response } from 'express';
import helmet from 'helmet';
import { decryptPayload, encryptPayload, mintTestJwt, signHmacSha256, verifyHmacSha256 } from './cryptoEngine.js';
import { createEndpointsRouter } from './endpoints.js';
import {
  getMailerMode,
  sendAdminAuditNotification,
  sendAuditReceipt,
  sendSecurityLogReport,
  sendThreatAlert,
} from './mailer.js';
import { createProxyShield, getProxyShieldMode } from './proxyShield.js';
import {
  broadcastSseEvent,
  clearQuarantine,
  emitTelemetry,
  getActiveQuarantines,
  getClientIp,
  getMitigated24hCount,
  getQuarantineCount,
  revokeToken,
  securityGuard,
  telemetryBus,
  type TelemetryEvent,
} from './securityGuard.js';
import { socAuth } from './socAuth.js';
import { getStoreMode } from './stateStore.js';
import {
  consumeBurnSecret,
  fetchAuditRequests,
  fetchSecurityEvents,
  insertBurnSecret,
  isJwksConfigured,
  isSupabaseConfigured,
  persistAuditRecord,
  persistTelemetryEvent,
  supabaseAdmin,
  updateAuditStatus,
} from './supabaseClient.js';

const PORT = Number(process.env.PORT) || 4000;
const app = express();

interface AuditRecord {
  id: string;
  referenceId: string;
  fullName: string;
  email: string;
  org: string;
  scopes: string[];
  notes: string;
  status: string;
  receivedAt: string;
}

const auditRecords: AuditRecord[] = [];
const recentTelemetry: TelemetryEvent[] = [];

interface ReportDispatchRecord {
  id: string;
  created_at: string;
  recipient_email: string;
  node_id: string | null;
  node_label: string | null;
  filter_phase: string;
  event_count: number;
  requested_by: 'USER_REQUEST' | 'SOC_ADMIN';
  status: 'PENDING' | 'SENT' | 'FAILED';
  sent_at: string | null;
}

const memoryReports: ReportDispatchRecord[] = [];

telemetryBus.on('telemetry', (evt: TelemetryEvent) => {
  recentTelemetry.push(evt);
  if (recentTelemetry.length > 200) {
    recentTelemetry.shift();
  }
  if (evt.level === 'ISOLATED' || evt.level === 'WARN') {
    void persistTelemetryEvent(evt);
  }
  if (evt.level === 'ISOLATED') {
    void sendThreatAlert(evt);
  }
});

app.use(helmet());
app.use(cors());
app.use(express.json({ limit: '2mb' }));

// Endpoint Agent, FIM & .exe Distribution Routes
app.use('/api', createEndpointsRouter());

// =========================================================================
// UNPROTECTED CONTROL, STATUS & TELEMETRY STREAM ROUTES
// =========================================================================

app.get('/api/health', async (_req: Request, res: Response) => {
  res.json({
    status: 'ONLINE',
    gateway: 'SEC_ARCH v4.2',
    supabase: isSupabaseConfigured() ? 'CONFIGURED' : 'OFFLINE',
    jwks: isJwksConfigured() ? 'ENABLED' : 'DISABLED',
    stateStore: getStoreMode(),
    proxyShield: getProxyShieldMode(),
    mailerMode: getMailerMode(),
    quarantineCount: await getQuarantineCount(),
    uptimeSeconds: Math.floor(process.uptime()),
  });
});

app.get('/api/status', async (_req: Request, res: Response) => {
  res.json({
    status: 'OPERATIONAL',
    uptimeSeconds: Math.floor(process.uptime()),
    gateway: 'SEC_ARCH v4.2',
    supabase: isSupabaseConfigured() ? 'CONNECTED' : 'FALLBACK',
    jwks: isJwksConfigured() ? 'ENABLED' : 'DISABLED',
    stateStore: getStoreMode(),
    proxyShield: getProxyShieldMode(),
    activeQuarantines: await getQuarantineCount(),
    mitigated24h: getMitigated24hCount(),
    avgLatencyMs: 3.4,
  });
});

app.get('/api/telemetry/stream', (req: Request, res: Response) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders?.();

  const ip = getClientIp(req);
  const initEvent = emitTelemetry(
    'SECURE',
    'STAGE_05_TELEMETRY',
    ip,
    'SSE telemetry stream connected',
    0,
    'NONE'
  );
  res.write(`data: ${JSON.stringify(initEvent)}\n\n`);

  const onTelemetry = (event: TelemetryEvent) => {
    res.write(`data: ${JSON.stringify(event)}\n\n`);
  };

  const onNamedSse = (payload: { eventName: string; data: unknown }) => {
    res.write(
      `event: ${payload.eventName}\ndata: ${JSON.stringify(payload.data)}\n\n`
    );
  };

  telemetryBus.on('telemetry', onTelemetry);
  telemetryBus.on('sse', onNamedSse);

  const heartbeat = setInterval(() => {
    res.write(': heartbeat\n\n');
  }, 15_000);

  req.on('close', () => {
    clearInterval(heartbeat);
    telemetryBus.off('telemetry', onTelemetry);
    telemetryBus.off('sse', onNamedSse);
  });
});

app.post('/api/reset-quarantine', async (req: Request, res: Response) => {
  const ip = getClientIp(req);
  const cleared = await clearQuarantine(ip);
  const event = emitTelemetry(
    'SECURE',
    'STAGE_05_RECOVERY',
    ip,
    cleared
      ? 'Quarantine cleared; nominal zero-trust state restored'
      : 'Recovery check completed; IP already nominal',
    0,
    'NONE'
  );
  res.json({
    status: 'CLEARED',
    ip,
    cleared,
    event,
  });
});

// =========================================================================
// REVERSE PROXY CLIENT SHIELD (/client-api -> CLIENT_ORIGIN_URL)
// Strictly mounted AFTER securityGuard
// =========================================================================

app.use('/client-api', securityGuard, createProxyShield());

// =========================================================================
// BURN-AFTER-READING SECRET VAULT
// =========================================================================

app.post(
  '/api/secrets',
  securityGuard,
  async (req: Request, res: Response) => {
    const { secretText, ttlMinutes } = req.body ?? {};
    if (typeof secretText !== 'string' || !secretText.trim()) {
      res.status(400).json({ error: 'secretText is required.' });
      return;
    }

    const ttl =
      typeof ttlMinutes === 'number' && ttlMinutes > 0 && ttlMinutes <= 1440
        ? ttlMinutes
        : 60;

    const id = crypto.randomUUID();
    const now = new Date();
    const expiresAt = new Date(now.getTime() + ttl * 60_000).toISOString();
    const encrypted = encryptPayload(secretText);

    await insertBurnSecret({
      id,
      created_at: now.toISOString(),
      expires_at: expiresAt,
      ciphertext: encrypted.ciphertext,
      iv: encrypted.iv,
      auth_tag: encrypted.authTag,
    });

    emitTelemetry(
      'SECURE',
      'STAGE_04_BURN_VAULT',
      getClientIp(req),
      `Provisioned one-time burn secret (${ttl}m TTL)`,
      0,
      'NONE'
    );

    res.status(201).json({
      id,
      expiresAt,
      sharePath: `/secret/${id}`,
    });
  }
);

app.get('/api/secrets/:id', async (req: Request, res: Response) => {
  const id = String(req.params.id || '');
  const row = await consumeBurnSecret(id);

  if (!row || new Date(row.expires_at).getTime() <= Date.now()) {
    res.status(410).json({ error: 'Secret already destroyed or expired.' });
    return;
  }

  try {
    const { plaintext } = decryptPayload(row.ciphertext, row.iv, row.auth_tag);
    const destroyedAt = new Date().toISOString();

    emitTelemetry(
      'SECURE',
      'STAGE_04_BURN_VAULT',
      getClientIp(req),
      `One-time secret ${id.slice(0, 8)} decrypted & permanently purged`,
      0,
      'NONE'
    );

    res.json({
      secretText: plaintext,
      destroyedAt,
    });
  } catch {
    res.status(410).json({ error: 'Secret already destroyed or expired.' });
  }
});

// =========================================================================
// FILE INTEGRITY VERIFIER (SERVER HMAC STAMPING)
// =========================================================================

app.post('/api/verify/sign', securityGuard, (req: Request, res: Response) => {
  const { filename, sha256, sizeBytes } = req.body ?? {};
  if (typeof sha256 !== 'string' || !/^[0-9a-fA-F]{64}$/.test(sha256)) {
    res.status(400).json({ error: 'Valid 64-char hex sha256 is required.' });
    return;
  }

  const signature = signHmacSha256(sha256);
  const stampedAt = new Date().toISOString();

  emitTelemetry(
    'SECURE',
    'STAGE_04_FILE_STAMP',
    getClientIp(req),
    `Stamped HMAC-SHA256 receipt for ${typeof filename === 'string' ? filename : 'artifact'} (${sizeBytes ?? 0}B)`,
    0,
    'NONE'
  );

  res.json({
    filename: typeof filename === 'string' ? filename : 'artifact',
    sha256: sha256.toLowerCase(),
    signature,
    stampedAt,
  });
});

app.post('/api/verify/check', securityGuard, (req: Request, res: Response) => {
  const { sha256, signature } = req.body ?? {};
  if (typeof sha256 !== 'string' || typeof signature !== 'string') {
    res.status(400).json({ error: 'sha256 and signature are required.' });
    return;
  }

  const valid = verifyHmacSha256(sha256, signature);
  const status = valid ? 'VERIFIED' : 'TAMPERED';

  emitTelemetry(
    valid ? 'SECURE' : 'WARN',
    'STAGE_04_FILE_CHECK',
    getClientIp(req),
    `File integrity check: ${status}`,
    valid ? 0 : 60,
    'NONE'
  );

  res.json({ valid, status });
});

// =========================================================================
// LIVE JWT & REVOCATION SANDBOX
// =========================================================================

app.post('/api/auth/test-token', async (req: Request, res: Response) => {
  const minted = await mintTestJwt();
  emitTelemetry(
    'SECURE',
    'STAGE_03_AUTH',
    getClientIp(req),
    'Minted 10m signed sandbox JWT',
    0,
    'NONE'
  );
  res.json(minted);
});

app.get(
  '/api/auth/protected-ping',
  securityGuard,
  (req: Request, res: Response) => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      res.status(401).json({
        status: 'UNAUTHORIZED',
        error: 'Authorization Bearer token required.',
      });
      return;
    }

    res.json({
      status: 'AUTHORIZED',
      timestamp: new Date().toISOString(),
    });
  }
);

app.post('/api/auth/revoke', async (req: Request, res: Response) => {
  const authHeader = req.headers.authorization;
  const token =
    typeof authHeader === 'string' && authHeader.startsWith('Bearer ')
      ? authHeader.slice(7).trim()
      : typeof req.body?.token === 'string'
        ? req.body.token.trim()
        : '';

  if (!token) {
    res.status(400).json({ error: 'Bearer token required to revoke.' });
    return;
  }

  await revokeToken(token);
  emitTelemetry(
    'WARN',
    'STAGE_03_REVOCATION',
    getClientIp(req),
    'Sandbox Bearer token added to distributed revoked store',
    85,
    'REVOKED_JWT'
  );

  res.json({ status: 'REVOKED' });
});

// =========================================================================
// PROTECTED CRYPTOGRAPHIC & AUDIT ROUTES (BEHIND securityGuard)
// =========================================================================

app.post('/api/encrypt', securityGuard, (req: Request, res: Response) => {
  const text = req.body?.text;
  if (typeof text !== 'string') {
    res.status(400).json({ error: 'Request body must include string "text".' });
    return;
  }

  const result = encryptPayload(text);
  emitTelemetry(
    'SECURE',
    'STAGE_04_ENCRYPTION',
    getClientIp(req),
    `Encrypted ${Buffer.byteLength(text, 'utf8')}B via AES-256-GCM`,
    0,
    'NONE'
  );
  res.json(result);
});

app.post('/api/decrypt', securityGuard, (req: Request, res: Response) => {
  const { ciphertext, iv, authTag } = req.body ?? {};
  if (
    typeof ciphertext !== 'string' ||
    typeof iv !== 'string' ||
    typeof authTag !== 'string'
  ) {
    res.status(400).json({
      error: 'Request body must include "ciphertext", "iv", and "authTag".',
    });
    return;
  }

  try {
    const result = decryptPayload(ciphertext, iv, authTag);
    emitTelemetry(
      'SECURE',
      'STAGE_04_ENCRYPTION',
      getClientIp(req),
      'Verified AES-256-GCM authTag & decrypted payload',
      0,
      'NONE'
    );
    res.json(result);
  } catch (err) {
    const message =
      err instanceof Error ? err.message : 'AES-256-GCM decryption failed.';
    emitTelemetry(
      'WARN',
      'STAGE_04_TAMPER_CHECK',
      getClientIp(req),
      message,
      60,
      'NONE'
    );
    res.status(400).json({ error: message });
  }
});

app.post(
  '/api/audit',
  securityGuard,
  async (req: Request, res: Response) => {
    const { fullName, email, org, scopes, notes } = req.body ?? {};
    if (
      typeof fullName !== 'string' ||
      !fullName.trim() ||
      typeof email !== 'string' ||
      !email.includes('@') ||
      typeof org !== 'string' ||
      !org.trim()
    ) {
      res.status(400).json({
        error: 'Valid fullName, email, and org are required.',
      });
      return;
    }

    const referenceId = `AUD-2026-${Math.floor(1000 + Math.random() * 9000)}`;
    const record: AuditRecord = {
      id: crypto.randomUUID(),
      referenceId,
      fullName: fullName.trim(),
      email: email.trim(),
      org: org.trim(),
      scopes: Array.isArray(scopes) ? scopes.map(String) : ['Cloud'],
      notes: typeof notes === 'string' ? notes.slice(0, 300) : '',
      status: 'NEW',
      receivedAt: new Date().toISOString(),
    };
    auditRecords.push(record);

    const persistedToSupabase = await persistAuditRecord(record);
    void sendAuditReceipt(record.email, record.referenceId, record.org);
    void sendAdminAuditNotification(record);

    emitTelemetry(
      'SECURE',
      'STAGE_05_AUDIT_INTAKE',
      getClientIp(req),
      `Logged audit intake ${referenceId} for ${record.org} & dispatched SOC Admin mail`,
      0,
      'NONE'
    );

    res.status(201).json({
      status: 'LOGGED',
      referenceId,
      receivedAt: record.receivedAt,
      persistedToSupabase,
      adminNotified: true,
    });
  }
);

// =========================================================================
// JWKS-PROTECTED SOC ADMIN API (/api/soc/*)
// =========================================================================

app.get('/api/soc/events', socAuth, async (req: Request, res: Response) => {
  const level =
    typeof req.query.level === 'string' ? req.query.level.toUpperCase() : undefined;
  const rows = await fetchSecurityEvents(recentTelemetry, level);
  res.json({ events: rows });
});

app.get('/api/soc/audits', socAuth, async (_req: Request, res: Response) => {
  const rows = await fetchAuditRequests(auditRecords);
  res.json({ audits: rows });
});

app.patch(
  '/api/soc/audits/:id',
  socAuth,
  async (req: Request, res: Response) => {
    const id = String(req.params.id || '');
    const status = String(req.body?.status || '').toUpperCase();
    if (!['NEW', 'SCHEDULED', 'COMPLETED'].includes(status)) {
      res.status(400).json({ error: 'Invalid audit status.' });
      return;
    }

    const updated = await updateAuditStatus(id, status, auditRecords);
    if (!updated) {
      res.status(404).json({ error: 'Audit record not found.' });
      return;
    }

    res.json({ status: 'UPDATED', id, auditStatus: status });
  }
);

app.get(
  '/api/soc/quarantine',
  socAuth,
  async (_req: Request, res: Response) => {
    res.json({ quarantines: await getActiveQuarantines() });
  }
);

app.post(
  '/api/soc/quarantine/release',
  socAuth,
  async (req: Request, res: Response) => {
    const ip = String(req.body?.ip || '').trim();
    if (!ip) {
      res.status(400).json({ error: 'Target IP is required.' });
      return;
    }

    const cleared = await clearQuarantine(ip);
    emitTelemetry(
      'SECURE',
      'STAGE_05_RECOVERY',
      ip,
      `SOC Admin released quarantine for ${ip}`,
      0,
      'NONE'
    );
    res.json({ status: 'RELEASED', ip, cleared });
  }
);

app.get(
  '/api/soc/export/events.csv',
  socAuth,
  async (req: Request, res: Response) => {
    const level =
      typeof req.query.level === 'string'
        ? req.query.level.toUpperCase()
        : undefined;
    const rows = await fetchSecurityEvents(recentTelemetry, level);

    const header = 'event_id,level,stage,client_ip,risk_score,created_at,detail';
    const csvLines = rows.map((r: Record<string, unknown>) => {
      const detail = String(r.detail ?? '').replace(/"/g, '""');
      return `"${r.event_id}","${r.level}","${r.stage}","${r.client_ip}",${r.risk_score},"${r.created_at}","${detail}"`;
    });

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader(
      'Content-Disposition',
      'attachment; filename="cyber-enc-dec-events.csv"'
    );
    res.send([header, ...csvLines].join('\n'));
  }
);

// =========================================================================
// ATTACK-PHASE-ONLY LOGS & REMOVE APIS (JWKS-PROTECTED)
// =========================================================================

async function queryAttackPhaseLogs(phase?: string, nodeId?: string) {
  const memRows = [...recentTelemetry]
    .reverse()
    .filter((e) => {
      const isAttack =
        Boolean(e.attackPhase) || e.level === 'WARN' || e.level === 'ISOLATED';
      if (!isAttack) return false;
      if (phase && phase !== 'ALL') {
        const effPhase = e.attackPhase || e.vector || '';
        if (effPhase !== phase) return false;
      }
      if (nodeId && nodeId !== 'ALL' && e.nodeId !== nodeId) return false;
      return true;
    })
    .map((e) => ({
      id: e.id,
      event_id: e.id,
      level: e.level,
      stage: e.stage,
      client_ip: e.ip,
      detail: e.detail,
      risk_score: e.riskScore,
      attack_phase:
        e.attackPhase ||
        (e.vector !== 'NONE' ? e.vector : 'NETWORK_INTRUSION'),
      node_id: e.nodeId ?? null,
      node_label: e.nodeLabel ?? null,
      evidence: e.evidence ?? null,
      created_at: e.timestamp,
    }));

  if (supabaseAdmin) {
    try {
      let query = supabaseAdmin
        .from('security_events')
        .select('*')
        .or('attack_phase.not.is.null,level.in.(WARN,ISOLATED)')
        .order('created_at', { ascending: false })
        .limit(100);

      if (phase && phase !== 'ALL') {
        query = query.eq('attack_phase', phase);
      }
      if (nodeId && nodeId !== 'ALL') {
        query = query.eq('node_id', nodeId);
      }

      const { data, error } = await query;
      if (!error && Array.isArray(data)) {
        const seen = new Set(
          data.map((row) => String(row.event_id || row.id))
        );
        const merged = [...data];
        for (const m of memRows) {
          if (!seen.has(String(m.event_id || m.id))) {
            merged.push(m);
          }
        }
        merged.sort((a, b) =>
          String(b.created_at || '').localeCompare(String(a.created_at || ''))
        );
        return merged.slice(0, 100);
      }
    } catch {
      // Fallback to memRows below
    }
  }

  return memRows.slice(0, 100);
}

app.get(
  '/api/soc/attack-logs',
  socAuth,
  async (req: Request, res: Response) => {
    const phase =
      typeof req.query.phase === 'string'
        ? req.query.phase.toUpperCase()
        : undefined;
    const nodeId =
      typeof req.query.nodeId === 'string' ? req.query.nodeId : undefined;
    const logs = await queryAttackPhaseLogs(phase, nodeId);
    res.json({ logs });
  }
);

app.delete(
  '/api/soc/attack-logs/:id',
  socAuth,
  async (req: Request, res: Response) => {
    const id = String(req.params.id || '');
    const idx = recentTelemetry.findIndex((e) => e.id === id);
    if (idx !== -1) {
      recentTelemetry.splice(idx, 1);
    }

    if (supabaseAdmin) {
      try {
        await supabaseAdmin
          .from('security_events')
          .delete()
          .or(`id.eq.${id},event_id.eq.${id}`);
      } catch {
        // Ignore
      }
    }

    broadcastSseEvent('log_removed', { id });
    res.json({ removed: true, id });
  }
);

// =========================================================================
// USER LOG REPORT REQUEST & SOC ADMIN EMAIL DISPATCH
// =========================================================================

app.post(
  '/api/reports/request',
  securityGuard,
  async (req: Request, res: Response) => {
    const { email, nodeLabel, filterPhase } = req.body ?? {};
    if (typeof email !== 'string' || !email.includes('@')) {
      res.status(400).json({ error: 'Valid recipient email is required.' });
      return;
    }

    const row: ReportDispatchRecord = {
      id: crypto.randomUUID(),
      created_at: new Date().toISOString(),
      recipient_email: email.trim(),
      node_id: null,
      node_label:
        typeof nodeLabel === 'string' && nodeLabel.trim()
          ? nodeLabel.trim()
          : null,
      filter_phase:
        typeof filterPhase === 'string' && filterPhase.trim()
          ? filterPhase.trim().toUpperCase()
          : 'ALL',
      event_count: 0,
      requested_by: 'USER_REQUEST',
      status: 'PENDING',
      sent_at: null,
    };

    memoryReports.unshift(row);
    if (supabaseAdmin) {
      try {
        await supabaseAdmin.from('report_dispatches').insert(row);
      } catch {
        // Fallback
      }
    }

    broadcastSseEvent('report_update', row);
    res.status(201).json({
      id: row.id,
      status: 'PENDING',
      message: 'Report request submitted to SOC.',
    });
  }
);

app.get('/api/soc/reports', socAuth, async (_req: Request, res: Response) => {
  if (supabaseAdmin) {
    try {
      const { data, error } = await supabaseAdmin
        .from('report_dispatches')
        .select('*')
        .order('created_at', { ascending: false });
      if (!error && Array.isArray(data)) {
        res.json({ reports: data });
        return;
      }
    } catch {
      // Fallback
    }
  }
  res.json({ reports: memoryReports });
});

app.post(
  '/api/soc/reports/send',
  socAuth,
  async (req: Request, res: Response) => {
    const { reportId, email, nodeId, filterPhase } = req.body ?? {};
    if (typeof email !== 'string' || !email.includes('@')) {
      res.status(400).json({ error: 'Valid recipient email is required.' });
      return;
    }

    const phase =
      typeof filterPhase === 'string' && filterPhase.trim()
        ? filterPhase.trim().toUpperCase()
        : 'ALL';
    const matching = await queryAttackPhaseLogs(phase, nodeId);

    const { deliveryMode } = await sendSecurityLogReport({
      email: email.trim(),
      nodeLabel: null,
      filterPhase: phase,
      events: matching.map((m: Record<string, unknown>) => ({
        timestamp: String(m.created_at || ''),
        level: String(m.level || 'WARN'),
        attackPhase: m.attack_phase ? String(m.attack_phase) : null,
        nodeLabel: m.node_label ? String(m.node_label) : null,
        detail: String(m.detail || ''),
        riskScore: Number(m.risk_score || 0),
      })),
    });

    const sentAt = new Date().toISOString();
    const targetId = typeof reportId === 'string' ? reportId : null;

    let updatedRecord: ReportDispatchRecord | undefined;
    if (targetId) {
      updatedRecord = memoryReports.find((r) => r.id === targetId);
      if (updatedRecord) {
        updatedRecord.status = 'SENT';
        updatedRecord.event_count = matching.length;
        updatedRecord.sent_at = sentAt;
      }
      if (supabaseAdmin) {
        try {
          await supabaseAdmin
            .from('report_dispatches')
            .update({
              status: 'SENT',
              event_count: matching.length,
              sent_at: sentAt,
            })
            .eq('id', targetId);
        } catch {
          // Ignore
        }
      }
    } else {
      updatedRecord = {
        id: crypto.randomUUID(),
        created_at: sentAt,
        recipient_email: email.trim(),
        node_id: typeof nodeId === 'string' ? nodeId : null,
        node_label: null,
        filter_phase: phase,
        event_count: matching.length,
        requested_by: 'SOC_ADMIN',
        status: 'SENT',
        sent_at: sentAt,
      };
      memoryReports.unshift(updatedRecord);
      if (supabaseAdmin) {
        try {
          await supabaseAdmin.from('report_dispatches').insert(updatedRecord);
        } catch {
          // Ignore
        }
      }
    }

    broadcastSseEvent('report_update', updatedRecord ?? { id: targetId, status: 'SENT' });
    res.json({
      status: 'SENT',
      email: email.trim(),
      eventCount: matching.length,
      sentAt,
      deliveryMode,
    });
  }
);

app.delete(
  '/api/soc/reports/:id',
  socAuth,
  async (req: Request, res: Response) => {
    const id = String(req.params.id || '');
    const idx = memoryReports.findIndex((r) => r.id === id);
    if (idx !== -1) memoryReports.splice(idx, 1);

    if (supabaseAdmin) {
      try {
        await supabaseAdmin.from('report_dispatches').delete().eq('id', id);
      } catch {
        // Ignore
      }
    }

    broadcastSseEvent('report_removed', { id });
    res.json({ removed: true, id });
  }
);

app.listen(PORT, () => {
  console.log(
    `[CYBER ENC-DEC] Security Gateway listening on http://localhost:${PORT} (store=${getStoreMode()}, proxy=${getProxyShieldMode()})`
  );
});
