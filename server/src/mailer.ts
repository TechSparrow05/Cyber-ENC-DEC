import { Resend } from 'resend';
import type { TelemetryEvent } from './securityGuard.js';

const RESEND_API_KEY = process.env.RESEND_API_KEY?.trim() || '';
const MAIL_FROM =
  process.env.MAIL_FROM?.trim() || 'security@cyber-enc-dec.io';
const ADMIN_ALERT_EMAIL =
  process.env.ADMIN_ALERT_EMAIL?.trim() || 'soc-alerts@cyber-enc-dec.io';

const resend = RESEND_API_KEY ? new Resend(RESEND_API_KEY) : null;

let lastThreatEmailAt = 0;
const THREAT_EMAIL_COOLDOWN_MS = 60_000;

export async function sendAuditReceipt(
  workEmail: string,
  referenceId: string,
  org: string
): Promise<void> {
  const subject = `[CYBER ENC-DEC] Security Audit Intake Confirmed (${referenceId})`;
  const text = [
    `Reference ID: ${referenceId}`,
    `Organization: ${org}`,
    `Status: LOGGED`,
    '',
    'Our cryptographic engineering team has received your security audit request.',
    'Expect an encrypted scheduling brief within 2 hours.',
  ].join('\n');

  if (!resend) {
    console.log(`[Mailer:ConsoleFallback] Audit receipt -> ${workEmail} | ${referenceId}`);
    return;
  }

  try {
    await resend.emails.send({
      from: MAIL_FROM,
      to: workEmail,
      subject,
      text,
    });
  } catch (err) {
    console.warn('[Mailer] Failed to send audit receipt:', err);
  }
}

export async function sendAdminAuditNotification(record: {
  referenceId: string;
  fullName: string;
  email: string;
  org: string;
  scopes: string[];
  notes: string;
  receivedAt: string;
}): Promise<void> {
  const subject = `[SOC ADMIN INTAKE] New Security Audit Request (${record.referenceId}) — ${record.org}`;
  const text = [
    `Reference ID: ${record.referenceId}`,
    `Submitted At: ${record.receivedAt}`,
    `Requester: ${record.fullName} <${record.email}>`,
    `Organization: ${record.org}`,
    `Audit Scope: ${record.scopes.join(', ')}`,
    `Architecture Notes: ${record.notes || 'None provided'}`,
  ].join('\n');

  if (!resend) {
    console.log(
      `[Mailer:ConsoleFallback] SOC Admin intake -> ${ADMIN_ALERT_EMAIL} | ${record.referenceId} (${record.org})`
    );
    return;
  }

  try {
    await resend.emails.send({
      from: MAIL_FROM,
      to: ADMIN_ALERT_EMAIL,
      subject,
      text,
    });
  } catch (err) {
    console.warn('[Mailer] Failed to send SOC Admin audit notification:', err);
  }
}

export async function sendThreatAlert(event: TelemetryEvent): Promise<void> {
  const now = Date.now();
  if (now - lastThreatEmailAt < THREAT_EMAIL_COOLDOWN_MS) {
    return;
  }
  lastThreatEmailAt = now;

  const subject = `[CYBER ENC-DEC ALERT] ${event.vector || 'THREAT'} Isolated (${event.ip})`;
  const text = [
    `Event ID: ${event.id}`,
    `Timestamp: ${event.timestamp}`,
    `Level: ${event.level}`,
    `Vector: ${event.vector || 'UNKNOWN'}`,
    `Client IP: ${event.ip}`,
    `Risk Score: ${event.riskScore}`,
    `Detail: ${event.detail}`,
  ].join('\n');

  if (!resend) {
    console.log(
      `[Mailer:ConsoleFallback] Threat alert -> ${ADMIN_ALERT_EMAIL} | ${event.vector} (${event.ip})`
    );
    return;
  }

  try {
    await resend.emails.send({
      from: MAIL_FROM,
      to: ADMIN_ALERT_EMAIL,
      subject,
      text,
    });
  } catch (err) {
    console.warn('[Mailer] Failed to send threat alert:', err);
  }
}

export async function sendSecurityLogReport(params: {
  email: string;
  nodeLabel?: string | null;
  filterPhase?: string;
  events: Array<{
    timestamp: string;
    level: string;
    attackPhase?: string | null;
    nodeLabel?: string | null;
    detail: string;
    riskScore: number;
  }>;
}): Promise<{ deliveryMode: 'RESEND' | 'SIMULATED_CONSOLE' }> {
  const isolatedCount = params.events.filter(
    (e) => e.level === 'ISOLATED'
  ).length;
  const warnCount = params.events.filter((e) => e.level === 'WARN').length;
  const subject = `[CYBER ENC-DEC] Security Incident Log Report (${params.events.length} events)`;

  const plainLines = [
    'CYBER ENC-DEC // SEC_ARCH v4.2 — SECURITY INCIDENT LOG REPORT',
    `Generated: ${new Date().toISOString()}`,
    `Scope: ${params.nodeLabel || 'All Nodes'} | Phase Filter: ${params.filterPhase || 'ALL'}`,
    `Summary: ${params.events.length} Events (${isolatedCount} ISOLATED, ${warnCount} WARN)`,
    '',
    ...params.events.map(
      (e) =>
        `[${e.timestamp}] [${e.level}] [${e.attackPhase || 'TELEMETRY'}] ${e.nodeLabel ? `(${e.nodeLabel}) ` : ''}${e.detail} (Risk: ${e.riskScore})`
    ),
  ];

  const rowsHtml = params.events
    .map(
      (e) => `
      <tr>
        <td style="padding:8px;border-bottom:1px solid #27272a;font-family:monospace;font-size:12px;color:#a1a1aa;">${e.timestamp}</td>
        <td style="padding:8px;border-bottom:1px solid #27272a;font-family:monospace;font-size:12px;color:${e.level === 'ISOLATED' ? '#ef4444' : '#f59e0b'};font-weight:bold;">${e.level}</td>
        <td style="padding:8px;border-bottom:1px solid #27272a;font-family:monospace;font-size:12px;color:#fafafa;">${e.attackPhase || 'N/A'}</td>
        <td style="padding:8px;border-bottom:1px solid #27272a;font-size:12px;color:#e4e4e7;">${e.detail}</td>
      </tr>`
    )
    .join('');

  const html = `
    <div style="background:#09090b;color:#fafafa;padding:24px;font-family:Inter,sans-serif;">
      <h2 style="margin:0 0 8px 0;font-size:18px;">[CYBER ENC-DEC] Security Incident Log Report</h2>
      <p style="margin:0 0 16px 0;color:#a1a1aa;font-size:13px;">
        Scope: ${params.nodeLabel || 'All Nodes'} · Phase: ${params.filterPhase || 'ALL'} · Total Events: ${params.events.length} (${isolatedCount} ISOLATED, ${warnCount} WARN)
      </p>
      <table style="width:100%;border-collapse:collapse;background:#111114;border:1px solid #27272a;">
        <thead>
          <tr style="text-align:left;border-bottom:1px solid #27272a;color:#71717a;font-size:11px;">
            <th style="padding:8px;">TIMESTAMP</th>
            <th style="padding:8px;">LEVEL</th>
            <th style="padding:8px;">ATTACK PHASE</th>
            <th style="padding:8px;">DETAIL</th>
          </tr>
        </thead>
        <tbody>${rowsHtml || '<tr><td colspan="4" style="padding:12px;color:#71717a;">No matching attack-phase events recorded.</td></tr>'}</tbody>
      </table>
    </div>
  `;

  if (!resend) {
    console.log(
      `[Mailer:ConsoleFallback] Security Log Report -> ${params.email} (${params.events.length} events)`
    );
    return { deliveryMode: 'SIMULATED_CONSOLE' };
  }

  try {
    await resend.emails.send({
      from: MAIL_FROM,
      to: params.email,
      subject,
      text: plainLines.join('\n'),
      html,
    });
    return { deliveryMode: 'RESEND' };
  } catch (err) {
    console.warn('[Mailer] Failed to send security log report:', err);
    return { deliveryMode: 'SIMULATED_CONSOLE' };
  }
}
