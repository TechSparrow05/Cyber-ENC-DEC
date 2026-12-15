import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Router, type Request, type Response } from 'express';
import {
  broadcastSseEvent,
  emitTelemetry,
  getClientIp,
} from './securityGuard.js';
import { socAuth } from './socAuth.js';
import { supabaseAdmin } from './supabaseClient.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const AGENT_EXE_PATH = path.resolve(
  __dirname,
  '../../agent/dist/cyber-enc-dec-agent.exe'
);

export interface EndpointNodeRecord {
  id: string;
  created_at: string;
  label: string;
  enrollment_key_hash: string;
  node_token_hash: string | null;
  hostname: string | null;
  os_info: string | null;
  cpu_model: string | null;
  cpu_cores: number | null;
  ram_total_gb: number | null;
  ram_used_pct: number | null;
  disk_used_pct: number | null;
  local_ip: string | null;
  uptime_sec: number | null;
  watched_path: string | null;
  status: 'PENDING' | 'ONLINE' | 'OFFLINE' | 'REVOKED';
  last_seen_at: string | null;
}

export interface EndpointFileRecord {
  id: string;
  node_id: string;
  relative_path: string;
  file_name: string;
  size_bytes: number;
  permissions: string | null;
  modified_at: string | null;
  sha256: string;
  baseline_sha256: string;
  integrity_status: 'VERIFIED' | 'MODIFIED' | 'SENSITIVE_EXPOSED';
  risk_flag: string | null;
  updated_at: string;
}

const memoryNodes = new Map<string, EndpointNodeRecord>();
const memoryFiles = new Map<string, EndpointFileRecord[]>();
const liveNodeTelemetry = new Map<
  string,
  {
    cpuPct: number;
    ramUsedPct: number;
    diskUsedPct: number;
    uptimeSec: number;
    filesPerSec: number;
    updatedAt: string;
  }
>();
const lastDbPersistAt = new Map<string, number>();

let cachedExeMeta: {
  mtimeMs: number;
  sizeBytes: number;
  sha256: string;
} | null = null;

function sha256Hex(val: string): string {
  return crypto.createHash('sha256').update(val, 'utf8').digest('hex');
}

function generateEnrollmentKey(): string {
  const partA = crypto.randomBytes(2).toString('hex').toUpperCase();
  const partB = crypto.randomBytes(2).toString('hex').toUpperCase();
  return `CED-NODE-${partA}-${partB}`;
}

function isSensitiveFileName(fileName: string): boolean {
  return (
    /^\.env(\..+)?$/i.test(fileName) ||
    /\.(pem|key|p12|pfx)$/i.test(fileName) ||
    /id_rsa/i.test(fileName)
  );
}

const PREVIEW_MIME_MAP: Record<string, string> = {
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.svg': 'image/svg+xml',
  '.bmp': 'image/bmp',
  '.ico': 'image/x-icon',
  '.mp3': 'audio/mpeg',
  '.wav': 'audio/wav',
  '.ogg': 'audio/ogg',
  '.m4a': 'audio/mp4',
  '.flac': 'audio/flac',
  '.aac': 'audio/aac',
  '.mp4': 'video/mp4',
  '.webm': 'video/webm',
  '.mov': 'video/quicktime',
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/plain; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.ts': 'text/plain; charset=utf-8',
  '.tsx': 'text/plain; charset=utf-8',
  '.js': 'text/plain; charset=utf-8',
  '.jsx': 'text/plain; charset=utf-8',
  '.css': 'text/plain; charset=utf-8',
  '.html': 'text/plain; charset=utf-8',
  '.xml': 'text/plain; charset=utf-8',
  '.csv': 'text/plain; charset=utf-8',
  '.log': 'text/plain; charset=utf-8',
  '.yml': 'text/plain; charset=utf-8',
  '.yaml': 'text/plain; charset=utf-8',
  '.sql': 'text/plain; charset=utf-8',
  '.py': 'text/plain; charset=utf-8',
  '.sh': 'text/plain; charset=utf-8',
  '.ps1': 'text/plain; charset=utf-8',
};

function getExeReleaseMetadata(): {
  available: boolean;
  filename: string;
  version: string;
  sizeBytes?: number;
  sha256?: string;
  downloadUrl?: string;
  buildHint?: string;
} {
  if (!fs.existsSync(AGENT_EXE_PATH)) {
    return {
      available: false,
      filename: 'cyber-enc-dec-agent.exe',
      version: '4.2.0',
      buildHint: 'Run npm run agent:build-exe',
    };
  }

  const stat = fs.statSync(AGENT_EXE_PATH);
  if (!cachedExeMeta || cachedExeMeta.mtimeMs !== stat.mtimeMs) {
    const buf = fs.readFileSync(AGENT_EXE_PATH);
    const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
    cachedExeMeta = {
      mtimeMs: stat.mtimeMs,
      sizeBytes: stat.size,
      sha256,
    };
  }

  return {
    available: true,
    filename: 'cyber-enc-dec-agent.exe',
    version: '4.2.0',
    sizeBytes: cachedExeMeta.sizeBytes,
    sha256: cachedExeMeta.sha256,
    downloadUrl: '/api/agent/download/windows',
  };
}

async function findNodeByToken(
  token: string
): Promise<EndpointNodeRecord | null> {
  const tokenHash = sha256Hex(token);
  if (supabaseAdmin) {
    try {
      const { data, error } = await supabaseAdmin
        .from('endpoint_nodes')
        .select('*')
        .eq('node_token_hash', tokenHash)
        .maybeSingle();
      if (!error && data) {
        return data as EndpointNodeRecord;
      }
    } catch {
      // Fallback
    }
  }

  for (const node of memoryNodes.values()) {
    if (node.node_token_hash === tokenHash) return node;
  }
  return null;
}

export function createEndpointsRouter(): Router {
  const router = Router();

  // =========================================================================
  // B. STANDALONE .EXE BINARY DISTRIBUTION ROUTES
  // =========================================================================

  router.get('/agent/release-info', (_req: Request, res: Response) => {
    res.json(getExeReleaseMetadata());
  });

  router.get('/agent/download/windows', (req: Request, res: Response) => {
    const meta = getExeReleaseMetadata();
    if (!meta.available || !meta.sha256) {
      res.status(404).json({
        error:
          'Windows .exe binary not built yet. Run npm run agent:build-exe.',
      });
      return;
    }

    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader(
      'Content-Disposition',
      'attachment; filename="cyber-enc-dec-agent.exe"'
    );
    res.setHeader('X-Checksum-SHA256', meta.sha256);

    emitTelemetry(
      'SECURE',
      'STAGE_05_AGENT_DIST',
      getClientIp(req),
      'Agent binary downloaded (cyber-enc-dec-agent.exe)',
      0,
      'NONE'
    );

    fs.createReadStream(AGENT_EXE_PATH).pipe(res);
  });

  // =========================================================================
  // A. SOC ADMIN ENDPOINT ROUTES (JWKS-PROTECTED)
  // =========================================================================

  router.post(
    '/soc/nodes/enroll',
    socAuth,
    async (req: Request, res: Response) => {
      const label =
        typeof req.body?.label === 'string' && req.body.label.trim()
          ? req.body.label.trim()
          : 'Client-Workstation';

      const nodeId = crypto.randomUUID();
      const enrollmentKey = generateEnrollmentKey();
      const keyHash = sha256Hex(enrollmentKey);
      const nowIso = new Date().toISOString();

      const record: EndpointNodeRecord = {
        id: nodeId,
        created_at: nowIso,
        label,
        enrollment_key_hash: keyHash,
        node_token_hash: null,
        hostname: null,
        os_info: null,
        cpu_model: null,
        cpu_cores: null,
        ram_total_gb: null,
        ram_used_pct: null,
        disk_used_pct: null,
        local_ip: null,
        uptime_sec: null,
        watched_path: null,
        status: 'PENDING',
        last_seen_at: null,
      };

      memoryNodes.set(nodeId, record);
      if (supabaseAdmin) {
        try {
          await supabaseAdmin.from('endpoint_nodes').insert({
            id: nodeId,
            created_at: nowIso,
            label,
            enrollment_key_hash: keyHash,
            status: 'PENDING',
          });
        } catch {
          // Keep in-memory fallback
        }
      }

      emitTelemetry(
        'SECURE',
        'STAGE_01_ENROLLMENT',
        getClientIp(req),
        `Generated enrollment key for node "${label}"`,
        0,
        'NONE'
      );

      res.status(201).json({
        nodeId,
        label,
        enrollmentKey,
        cliCommand: `npm run agent:init -- --key ${enrollmentKey} --watch ./target-folder`,
        exeCommand: `cyber-enc-dec-agent.exe init --key ${enrollmentKey} --watch C:\\path\\to\\folder`,
        downloadUrl: '/api/agent/download/windows',
      });
    }
  );

  router.get('/soc/nodes', socAuth, async (_req: Request, res: Response) => {
    let nodes: EndpointNodeRecord[] = [];
    let allFiles: EndpointFileRecord[] = [];

    if (supabaseAdmin) {
      try {
        const [{ data: nData, error: nErr }, { data: fData }] =
          await Promise.all([
            supabaseAdmin
              .from('endpoint_nodes')
              .select('*')
              .order('created_at', { ascending: false }),
            supabaseAdmin
              .from('endpoint_files')
              .select('node_id, integrity_status'),
          ]);
        if (!nErr && Array.isArray(nData)) {
          nodes = nData as EndpointNodeRecord[];
          allFiles = (fData as EndpointFileRecord[]) || [];
        }
      } catch {
        // Fallback
      }
    }

    if (nodes.length === 0 && memoryNodes.size > 0) {
      nodes = Array.from(memoryNodes.values()).sort((a, b) =>
        b.created_at.localeCompare(a.created_at)
      );
      allFiles = Array.from(memoryFiles.values()).flat();
    }

    const nowMs = Date.now();
    const enriched = nodes.map((node) => {
      let effectiveStatus = node.status;
      if (
        node.status === 'ONLINE' &&
        node.last_seen_at &&
        nowMs - new Date(node.last_seen_at).getTime() > 60_000
      ) {
        effectiveStatus = 'OFFLINE';
      }

      const nodeFiles = allFiles.filter((f) => f.node_id === node.id);
      return {
        ...node,
        status: effectiveStatus,
        liveTelemetry: liveNodeTelemetry.get(node.id) ?? null,
        totalFiles: nodeFiles.length,
        modifiedFiles: nodeFiles.filter(
          (f) => f.integrity_status === 'MODIFIED'
        ).length,
        sensitiveFiles: nodeFiles.filter(
          (f) => f.integrity_status === 'SENSITIVE_EXPOSED'
        ).length,
      };
    });

    res.json({ nodes: enriched });
  });

  router.get(
    '/soc/nodes/:id/files',
    socAuth,
    async (req: Request, res: Response) => {
      const nodeId = String(req.params.id || '');
      let files: EndpointFileRecord[] = [];

      if (supabaseAdmin) {
        try {
          const { data, error } = await supabaseAdmin
            .from('endpoint_files')
            .select('*')
            .eq('node_id', nodeId);
          if (!error && Array.isArray(data)) {
            files = data as EndpointFileRecord[];
          }
        } catch {
          // Fallback
        }
      }

      if (files.length === 0) {
        files = memoryFiles.get(nodeId) || [];
      }

      const rank: Record<string, number> = {
        MODIFIED: 0,
        SENSITIVE_EXPOSED: 1,
        VERIFIED: 2,
      };

      files.sort((a, b) => {
        const rDiff =
          (rank[a.integrity_status] ?? 9) - (rank[b.integrity_status] ?? 9);
        if (rDiff !== 0) return rDiff;
        return a.relative_path.localeCompare(b.relative_path);
      });

      res.json({ files });
    }
  );

  router.post(
    '/soc/nodes/:id/revoke',
    socAuth,
    async (req: Request, res: Response) => {
      const nodeId = String(req.params.id || '');
      const memNode = memoryNodes.get(nodeId);
      if (memNode) {
        memNode.status = 'REVOKED';
      }

      if (supabaseAdmin) {
        try {
          await supabaseAdmin
            .from('endpoint_nodes')
            .update({ status: 'REVOKED' })
            .eq('id', nodeId);
        } catch {
          // Ignore
        }
      }

      emitTelemetry(
        'WARN',
        'STAGE_03_REVOCATION',
        getClientIp(req),
        `SOC Admin revoked endpoint node ${nodeId.slice(0, 8)}`,
        85,
        'REVOKED_JWT'
      );

      res.json({ status: 'REVOKED', nodeId });
    }
  );

  router.delete(
    '/soc/nodes/:id',
    socAuth,
    async (req: Request, res: Response) => {
      const id = String(req.params.id || '');
      memoryNodes.delete(id);
      memoryFiles.delete(id);
      liveNodeTelemetry.delete(id);

      if (supabaseAdmin) {
        try {
          await supabaseAdmin.from('endpoint_nodes').delete().eq('id', id);
        } catch {
          // Ignore
        }
      }

      broadcastSseEvent('node_removed', { id });
      res.json({ removed: true, id });
    }
  );

  router.delete(
    '/soc/nodes/:nodeId/files/:fileId',
    socAuth,
    async (req: Request, res: Response) => {
      const nodeId = String(req.params.nodeId || '');
      const fileId = String(req.params.fileId || '');

      const existing = memoryFiles.get(nodeId);
      if (existing) {
        memoryFiles.set(
          nodeId,
          existing.filter((f) => f.id !== fileId)
        );
      }

      if (supabaseAdmin) {
        try {
          await supabaseAdmin
            .from('endpoint_files')
            .delete()
            .eq('id', fileId)
            .eq('node_id', nodeId);
        } catch {
          // Ignore
        }
      }

      broadcastSseEvent('fim_file_removed', { nodeId, fileId });
      res.json({ removed: true, fileId });
    }
  );

  router.get(
    '/soc/nodes/:nodeId/files/:fileId/preview',
    socAuth,
    async (req: Request, res: Response) => {
      const nodeId = String(req.params.nodeId || '');
      const fileId = String(req.params.fileId || '');

      let node: EndpointNodeRecord | undefined = memoryNodes.get(nodeId);
      let file: EndpointFileRecord | undefined = (
        memoryFiles.get(nodeId) || []
      ).find((f) => f.id === fileId);

      if (supabaseAdmin && (!node || !file)) {
        try {
          if (!node) {
            const { data } = await supabaseAdmin
              .from('endpoint_nodes')
              .select('*')
              .eq('id', nodeId)
              .maybeSingle();
            if (data) node = data as EndpointNodeRecord;
          }
          if (!file) {
            const { data } = await supabaseAdmin
              .from('endpoint_files')
              .select('*')
              .eq('id', fileId)
              .eq('node_id', nodeId)
              .maybeSingle();
            if (data) file = data as EndpointFileRecord;
          }
        } catch {
          // Ignore
        }
      }

      if (!node || !file || !node.watched_path) {
        res.status(404).json({ error: 'Endpoint file record not found.' });
        return;
      }

      if (
        file.integrity_status === 'SENSITIVE_EXPOSED' ||
        isSensitiveFileName(file.file_name)
      ) {
        res.status(403).json({
          error:
            'Preview blocked: sensitive credential/key files are protected by zero-knowledge policy.',
        });
        return;
      }

      const rootDir = path.resolve(node.watched_path);
      const fullPath = path.resolve(rootDir, file.relative_path);
      if (
        fullPath !== rootDir &&
        !fullPath.startsWith(`${rootDir}${path.sep}`)
      ) {
        res.status(403).json({ error: 'Path traversal blocked.' });
        return;
      }

      if (!fs.existsSync(fullPath)) {
        res.status(404).json({
          error:
            'File is not accessible on gateway local disk (remote endpoint metadata-only mode).',
        });
        return;
      }

      const ext = path.extname(file.file_name).toLowerCase();
      const mime = PREVIEW_MIME_MAP[ext];
      if (!mime) {
        res.status(415).json({
          error: `Preview not supported for "${ext || 'binary'}" files. Only text, image, audio, and video files are viewable.`,
        });
        return;
      }

      res.setHeader('Content-Type', mime);
      res.sendFile(fullPath);
    }
  );

  // =========================================================================
  // C. AGENT INGESTION ROUTES
  // =========================================================================

  router.post('/agent/register', async (req: Request, res: Response) => {
    const { enrollmentKey, specs, watchedPath } = req.body ?? {};
    if (typeof enrollmentKey !== 'string' || !enrollmentKey.trim()) {
      res.status(400).json({ error: 'enrollmentKey is required.' });
      return;
    }

    const keyHash = sha256Hex(enrollmentKey.trim());
    let targetNode: EndpointNodeRecord | null = null;

    if (supabaseAdmin) {
      try {
        const { data, error } = await supabaseAdmin
          .from('endpoint_nodes')
          .select('*')
          .eq('enrollment_key_hash', keyHash)
          .maybeSingle();
        if (!error && data) {
          targetNode = data as EndpointNodeRecord;
        }
      } catch {
        // Fallback
      }
    }

    if (!targetNode) {
      for (const n of memoryNodes.values()) {
        if (n.enrollment_key_hash === keyHash) {
          targetNode = n;
          break;
        }
      }
    }

    if (!targetNode || targetNode.status !== 'PENDING') {
      res.status(401).json({
        error: 'Invalid, expired, or already-used enrollment key.',
      });
      return;
    }

    const nodeToken = crypto.randomBytes(32).toString('hex');
    const tokenHash = sha256Hex(nodeToken);
    const nowIso = new Date().toISOString();

    const updatedFields = {
      node_token_hash: tokenHash,
      hostname: String(specs?.hostname || 'unknown'),
      os_info: String(specs?.osInfo || 'unknown'),
      cpu_model: String(specs?.cpuModel || 'unknown'),
      cpu_cores: Number(specs?.cpuCores || 1),
      ram_total_gb: Number(specs?.ramTotalGb || 0),
      ram_used_pct: Number(specs?.ramUsedPct || 0),
      disk_used_pct: Number(specs?.diskUsedPct || 0),
      local_ip: String(specs?.localIp || getClientIp(req)),
      uptime_sec: Number(specs?.uptimeSec || 0),
      watched_path: String(watchedPath || '.'),
      status: 'ONLINE' as const,
      last_seen_at: nowIso,
    };

    const memTarget = memoryNodes.get(targetNode.id);
    if (memTarget) {
      Object.assign(memTarget, updatedFields);
    } else {
      memoryNodes.set(targetNode.id, { ...targetNode, ...updatedFields });
    }

    if (supabaseAdmin) {
      try {
        await supabaseAdmin
          .from('endpoint_nodes')
          .update(updatedFields)
          .eq('id', targetNode.id);
      } catch {
        // Ignore
      }
    }

    emitTelemetry(
      'SECURE',
      'STAGE_01_MONITORING',
      getClientIp(req),
      `Endpoint node "${targetNode.label}" (${updatedFields.hostname}) enrolled & ONLINE`,
      0,
      'NONE'
    );

    res.json({
      nodeId: targetNode.id,
      nodeToken,
      label: targetNode.label,
    });
  });

  router.post('/agent/heartbeat', async (req: Request, res: Response) => {
    const authHeader = req.headers.authorization;
    const token =
      typeof authHeader === 'string' && authHeader.startsWith('Bearer ')
        ? authHeader.slice(7).trim()
        : '';

    if (!token) {
      res.status(401).json({ error: 'Missing node Bearer token.' });
      return;
    }

    const node = await findNodeByToken(token);
    if (!node || node.status === 'REVOKED') {
      res.status(401).json({ error: 'Node token invalid or revoked.' });
      return;
    }

    const nowIso = new Date().toISOString();
    const patch = {
      ram_used_pct: Number(req.body?.ramUsedPct ?? node.ram_used_pct ?? 0),
      disk_used_pct: Number(req.body?.diskUsedPct ?? node.disk_used_pct ?? 0),
      uptime_sec: Number(req.body?.uptimeSec ?? node.uptime_sec ?? 0),
      status: 'ONLINE' as const,
      last_seen_at: nowIso,
    };

    const memNode = memoryNodes.get(node.id);
    if (memNode) Object.assign(memNode, patch);

    if (supabaseAdmin) {
      try {
        await supabaseAdmin
          .from('endpoint_nodes')
          .update(patch)
          .eq('id', node.id);
      } catch {
        // Ignore
      }
    }

    res.json({ status: 'OK', lastSeenAt: nowIso });
  });

  // High-frequency 1-second tick (never writes healthy ticks to security_events)
  router.post('/agent/tick', async (req: Request, res: Response) => {
    const authHeader = req.headers.authorization;
    const token =
      typeof authHeader === 'string' && authHeader.startsWith('Bearer ')
        ? authHeader.slice(7).trim()
        : '';

    if (!token) {
      res.status(401).json({ error: 'Missing node Bearer token.' });
      return;
    }

    const node = await findNodeByToken(token);
    if (!node || node.status === 'REVOKED') {
      res.status(401).json({ error: 'Node token invalid or revoked.' });
      return;
    }

    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const tickPayload = {
      nodeId: node.id,
      cpuPct: Number(req.body?.cpuPct ?? 0),
      ramUsedPct: Number(req.body?.ramUsedPct ?? 0),
      diskUsedPct: Number(req.body?.diskUsedPct ?? 0),
      uptimeSec: Number(req.body?.uptimeSec ?? 0),
      filesPerSec: Number(req.body?.filesPerSec ?? 0),
      updatedAt: nowIso,
    };

    liveNodeTelemetry.set(node.id, tickPayload);
    const memNode = memoryNodes.get(node.id);
    if (memNode) {
      memNode.ram_used_pct = tickPayload.ramUsedPct;
      memNode.disk_used_pct = tickPayload.diskUsedPct;
      memNode.uptime_sec = tickPayload.uptimeSec;
      memNode.status = 'ONLINE';
      memNode.last_seen_at = nowIso;
    }

    broadcastSseEvent('node_tick', tickPayload);

    // Throttle Supabase endpoint_nodes updates to once every 15 seconds
    const lastPersist = lastDbPersistAt.get(node.id) ?? 0;
    if (supabaseAdmin && nowMs - lastPersist >= 15_000) {
      lastDbPersistAt.set(node.id, nowMs);
      void supabaseAdmin
        .from('endpoint_nodes')
        .update({
          ram_used_pct: tickPayload.ramUsedPct,
          disk_used_pct: tickPayload.diskUsedPct,
          uptime_sec: tickPayload.uptimeSec,
          status: 'ONLINE',
          last_seen_at: nowIso,
        })
        .eq('id', node.id);
    }

    res.json({ ok: true });
  });

  // Confirmed Attack-Phase alert from local AttackFinder
  router.post('/agent/attack-alert', async (req: Request, res: Response) => {
    const authHeader = req.headers.authorization;
    const token =
      typeof authHeader === 'string' && authHeader.startsWith('Bearer ')
        ? authHeader.slice(7).trim()
        : '';

    if (!token) {
      res.status(401).json({ error: 'Missing node Bearer token.' });
      return;
    }

    const node = await findNodeByToken(token);
    if (!node || node.status === 'REVOKED') {
      res.status(401).json({ error: 'Node token invalid or revoked.' });
      return;
    }

    const attackPhase = String(req.body?.attackPhase || 'TAMPER_EXECUTION');
    const severity =
      req.body?.severity === 'ISOLATED' ? 'ISOLATED' : 'WARN';
    const summary = String(
      req.body?.summary || `Attack phase ${attackPhase} detected on ${node.label}`
    );
    const evidence =
      req.body?.evidence && typeof req.body.evidence === 'object'
        ? (req.body.evidence as Record<string, unknown>)
        : {};

    const event = emitTelemetry(
      severity,
      `PHASE_${attackPhase}`,
      getClientIp(req),
      summary,
      severity === 'ISOLATED' ? 100 : 75,
      'NONE',
      {
        attackPhase,
        nodeId: node.id,
        nodeLabel: node.label,
        evidence,
      }
    );

    broadcastSseEvent('attack_phase', event);
    res.status(201).json({ logged: true, eventId: event.id });
  });

  router.post('/agent/fim', async (req: Request, res: Response) => {
    const authHeader = req.headers.authorization;
    const token =
      typeof authHeader === 'string' && authHeader.startsWith('Bearer ')
        ? authHeader.slice(7).trim()
        : '';

    if (!token) {
      res.status(401).json({ error: 'Missing node Bearer token.' });
      return;
    }

    const node = await findNodeByToken(token);
    if (!node || node.status === 'REVOKED') {
      res.status(401).json({ error: 'Node token invalid or revoked.' });
      return;
    }

    const incoming = Array.isArray(req.body?.files) ? req.body.files : [];
    const nowIso = new Date().toISOString();

    let existingFiles: EndpointFileRecord[] = memoryFiles.get(node.id) || [];
    if (supabaseAdmin && existingFiles.length === 0) {
      try {
        const { data } = await supabaseAdmin
          .from('endpoint_files')
          .select('*')
          .eq('node_id', node.id);
        if (Array.isArray(data)) existingFiles = data as EndpointFileRecord[];
      } catch {
        // Ignore
      }
    }

    const existingMap = new Map<string, EndpointFileRecord>();
    existingFiles.forEach((f) => existingMap.set(f.relative_path, f));

    let modifiedCount = 0;
    let sensitiveCount = 0;
    const upsertRows: EndpointFileRecord[] = [];

    for (const raw of incoming) {
      if (
        typeof raw?.relativePath !== 'string' ||
        typeof raw?.sha256 !== 'string'
      ) {
        continue;
      }

      const prev = existingMap.get(raw.relativePath);
      const baselineSha = prev ? prev.baseline_sha256 : raw.sha256;
      const fileName = String(
        raw.fileName || path.basename(raw.relativePath)
      );

      let integrityStatus: EndpointFileRecord['integrity_status'] =
        'VERIFIED';
      let riskFlag: string | null = null;

      if (prev && prev.baseline_sha256 !== raw.sha256) {
        integrityStatus = 'MODIFIED';
        riskFlag = 'HASH_MISMATCH_TAMPER';
        modifiedCount += 1;

        emitTelemetry(
          'ISOLATED',
          'STAGE_02_FIM_TAMPER',
          getClientIp(req),
          `FIM hash mismatch on ${node.label}: ${raw.relativePath}`,
          100,
          'NONE'
        );
      } else if (isSensitiveFileName(fileName)) {
        integrityStatus = 'SENSITIVE_EXPOSED';
        riskFlag = 'SENSITIVE_SECRET_FILE';
        sensitiveCount += 1;
      }

      const row: EndpointFileRecord = {
        id: prev?.id || crypto.randomUUID(),
        node_id: node.id,
        relative_path: raw.relativePath,
        file_name: fileName,
        size_bytes: Number(raw.sizeBytes || 0),
        permissions: raw.permissions ? String(raw.permissions) : null,
        modified_at: raw.modifiedAt ? String(raw.modifiedAt) : null,
        sha256: raw.sha256,
        baseline_sha256: baselineSha,
        integrity_status: integrityStatus,
        risk_flag: riskFlag,
        updated_at: nowIso,
      };

      existingMap.set(raw.relativePath, row);
      upsertRows.push(row);
    }

    memoryFiles.set(node.id, Array.from(existingMap.values()));

    if (supabaseAdmin && upsertRows.length > 0) {
      try {
        await supabaseAdmin
          .from('endpoint_files')
          .upsert(upsertRows, { onConflict: 'node_id,relative_path' });
      } catch {
        // Keep in-memory copy
      }
    }

    res.json({
      scanned: upsertRows.length,
      modified: modifiedCount,
      sensitive: sensitiveCount,
    });
  });

  return router;
}
