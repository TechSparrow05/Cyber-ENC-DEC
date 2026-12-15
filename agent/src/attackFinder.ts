import path from 'node:path';
import { appendAgentLog } from './daemon';
import type { TickMetrics } from './monitor';

export type AttackPhase =
  | 'RECON_EXPOSURE'
  | 'TAMPER_EXECUTION'
  | 'RANSOMWARE_BURST'
  | 'RESOURCE_ANOMALY';

export interface AttackAlertPayload {
  attackPhase: AttackPhase;
  severity: 'WARN' | 'ISOLATED';
  summary: string;
  evidence: Record<string, unknown>;
  detectedAt: string;
}

const SENSITIVE_RE =
  /(^\.env(\..+)?$|\.(pem|key|p12|pfx)$|id_rsa|credentials\.json)/i;
const SUSPICIOUS_EXTS = new Set(['.ps1', '.bat', '.vbs', '.exe', '.sh']);
const RANSOMWARE_EXTS = new Set(['.locked', '.enc', '.crypt']);

export class AttackFinder {
  private dedupeMap = new Map<string, number>();
  private recentFileEvents: number[] = [];
  private consecutiveHighCpu = 0;

  private readonly serverUrl: string;
  private readonly nodeToken: string;
  private readonly onAlert?: (alert: AttackAlertPayload) => void;

  constructor(
    serverUrl: string,
    nodeToken: string,
    onAlert?: (alert: AttackAlertPayload) => void
  ) {
    this.serverUrl = serverUrl;
    this.nodeToken = nodeToken;
    this.onAlert = onAlert;
  }

  private shouldEmit(dedupeKey: string): boolean {
    const now = Date.now();
    const last = this.dedupeMap.get(dedupeKey) ?? 0;
    if (now - last < 5000) return false;
    this.dedupeMap.set(dedupeKey, now);
    return true;
  }

  private async dispatchAlert(payload: AttackAlertPayload): Promise<void> {
    this.onAlert?.(payload);
    appendAgentLog(
      'ATTACK',
      `${payload.attackPhase} (${payload.severity}): ${payload.summary}`
    );
    try {
      const res = await fetch(`${this.serverUrl}/api/agent/attack-alert`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${this.nodeToken}`,
        },
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        const bodyText = await res.text().catch(() => '');
        appendAgentLog(
          'ERROR',
          `POST /api/agent/attack-alert failed HTTP ${res.status}: ${bodyText}`
        );
      } else {
        appendAgentLog(
          'ALERT_SENT',
          `POST /api/agent/attack-alert -> HTTP ${res.status} (${payload.attackPhase})`
        );
      }
    } catch (err) {
      appendAgentLog(
        'ERROR',
        `POST /api/agent/attack-alert network error: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  public evaluateTick(metrics: TickMetrics): void {
    if (metrics.cpuPct > 90) {
      this.consecutiveHighCpu += 1;
    } else {
      this.consecutiveHighCpu = 0;
    }

    if (
      (this.consecutiveHighCpu >= 5 || metrics.ramUsedPct > 95) &&
      this.shouldEmit('RESOURCE_ANOMALY')
    ) {
      void this.dispatchAlert({
        attackPhase: 'RESOURCE_ANOMALY',
        severity: 'WARN',
        summary: `Resource exhaustion anomaly (CPU ${metrics.cpuPct}%, RAM ${metrics.ramUsedPct}%)`,
        evidence: {
          cpuPct: metrics.cpuPct,
          ramUsedPct: metrics.ramUsedPct,
          consecutiveHighCpu: this.consecutiveHighCpu,
        },
        detectedAt: new Date().toISOString(),
      });
    }
  }

  public evaluateFileEvent(params: {
    eventType: 'add' | 'change' | 'unlink';
    relativePath: string;
    sha256?: string;
    baselineSha256?: string;
  }): void {
    const now = Date.now();
    const normalizedRel = params.relativePath.replace(/\\/g, '/');
    const fileName = path.posix.basename(normalizedRel).toLowerCase();
    const ext = path.posix.extname(fileName).toLowerCase();
    const isRansomExt = RANSOMWARE_EXTS.has(ext);
    const isSuspiciousExec = SUSPICIOUS_EXTS.has(ext);

    // Sliding 3-second window for RANSOMWARE_BURST (>= 5 events)
    this.recentFileEvents = this.recentFileEvents.filter(
      (ts) => now - ts <= 3000
    );
    this.recentFileEvents.push(now);

    if (
      (this.recentFileEvents.length >= 5 || isRansomExt) &&
      this.shouldEmit(`RANSOMWARE_BURST:${isRansomExt ? normalizedRel : 'burst'}`)
    ) {
      void this.dispatchAlert({
        attackPhase: 'RANSOMWARE_BURST',
        severity: 'ISOLATED',
        summary: isRansomExt
          ? `Ransomware extension detected: ${normalizedRel}`
          : `Rapid file encryption/burst (${this.recentFileEvents.length} ops in 3s)`,
        evidence: {
          relativePath: normalizedRel,
          fileName,
          opsIn3s: this.recentFileEvents.length,
          eventType: params.eventType,
        },
        detectedAt: new Date().toISOString(),
      });
    }

    // RECON_EXPOSURE: sensitive files exposed
    if (
      params.eventType !== 'unlink' &&
      SENSITIVE_RE.test(fileName) &&
      this.shouldEmit(`RECON_EXPOSURE:${normalizedRel}`)
    ) {
      void this.dispatchAlert({
        attackPhase: 'RECON_EXPOSURE',
        severity: 'WARN',
        summary: `Sensitive credential/key file exposed: ${normalizedRel}`,
        evidence: {
          relativePath: normalizedRel,
          fileName,
        },
        detectedAt: new Date().toISOString(),
      });
    }

    // TAMPER_EXECUTION: hash mismatch OR suspicious script/executable drop
    const hashMismatch =
      Boolean(params.baselineSha256) &&
      Boolean(params.sha256) &&
      params.baselineSha256 !== params.sha256;
    const suspiciousDrop =
      params.eventType === 'add' && isSuspiciousExec;

    if (
      (hashMismatch || suspiciousDrop) &&
      this.shouldEmit(`TAMPER_EXECUTION:${normalizedRel}`)
    ) {
      void this.dispatchAlert({
        attackPhase: 'TAMPER_EXECUTION',
        severity: 'ISOLATED',
        summary: hashMismatch
          ? `File hash tamper detected: ${normalizedRel}`
          : `Suspicious executable/script dropped: ${normalizedRel}`,
        evidence: {
          relativePath: normalizedRel,
          fileName,
          hashMismatch,
          suspiciousDrop,
          sha256: params.sha256,
        },
        detectedAt: new Date().toISOString(),
      });
    }
  }
}
