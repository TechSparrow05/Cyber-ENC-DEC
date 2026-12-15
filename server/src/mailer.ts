import nodemailer from 'nodemailer';
import { Resend } from 'resend';
import type { TelemetryEvent } from './securityGuard.js';

export type DeliveryMode = 'SMTP' | 'RESEND' | 'SIMULATED_CONSOLE';

const SMTP_HOST = process.env.SMTP_HOST?.trim() || 'smtp.gmail.com';
const SMTP_PORT = Number(process.env.SMTP_PORT || 465);
const SMTP_SECURE = process.env.SMTP_SECURE
  ? process.env.SMTP_SECURE.trim().toLowerCase() === 'true'
  : SMTP_PORT === 465;
const SMTP_USER = process.env.SMTP_USER?.trim() || '';
const SMTP_PASS = process.env.SMTP_PASS?.trim() || '';

const RESEND_API_KEY = process.env.RESEND_API_KEY?.trim() || '';
const RAW_MAIL_FROM = process.env.MAIL_FROM?.trim() || '';
const MAIL_FROM =
  SMTP_USER && SMTP_PASS
    ? RAW_MAIL_FROM && !RAW_MAIL_FROM.endsWith('@resend.dev')
      ? RAW_MAIL_FROM
      : `[CYBER ENC-DEC] <${SMTP_USER}>`
    : RAW_MAIL_FROM || 'security@cyber-enc-dec.io';
const ADMIN_ALERT_EMAIL =
  process.env.ADMIN_ALERT_EMAIL?.trim() ||
  SMTP_USER ||
  'soc-alerts@cyber-enc-dec.io';

const smtpTransporter =
  SMTP_USER && SMTP_PASS
    ? nodemailer.createTransport({
        host: SMTP_HOST,
        port: SMTP_PORT,
        secure: SMTP_SECURE,
        auth: {
          user: SMTP_USER,
          pass: SMTP_PASS,
        },
      })
    : null;

const resend = !smtpTransporter && RESEND_API_KEY ? new Resend(RESEND_API_KEY) : null;

let lastThreatEmailAt = 0;
const THREAT_EMAIL_COOLDOWN_MS = 60_000;

export function getMailerMode(): DeliveryMode {
  if (smtpTransporter) return 'SMTP';
  if (resend) return 'RESEND';
  return 'SIMULATED_CONSOLE';
}

export async function verifyMailerConnection(): Promise<{
  mode: DeliveryMode;
  ok: boolean;
  error?: string;
}> {
  const mode = getMailerMode();
  if (mode === 'SMTP' && smtpTransporter) {
    try {
      await smtpTransporter.verify();
      return { mode, ok: true };
    } catch (err) {
      return {
        mode,
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }
  return { mode, ok: mode !== 'SIMULATED_CONSOLE' };
}

async function dispatchEmail(params: {
  to: string;
  subject: string;
  text: string;
  html?: string;
  consoleTag: string;
}): Promise<{ deliveryMode: DeliveryMode }> {
  if (smtpTransporter) {
    try {
      await smtpTransporter.sendMail({
        from: MAIL_FROM,
        to: params.to,
        subject: params.subject,
        text: params.text,
        html: params.html,
      });
      console.log(`[Mailer:SMTP] Sent -> ${params.to} | ${params.subject}`);
      return { deliveryMode: 'SMTP' };
    } catch (err) {
      console.warn(
        `[Mailer:SMTP] Failed sending to ${params.to}:`,
        err instanceof Error ? err.message : err
      );
      return { deliveryMode: 'SIMULATED_CONSOLE' };
    }
  }

  if (resend) {
    try {
      const { error } = await resend.emails.send({
        from: MAIL_FROM,
        to: params.to,
        subject: params.subject,
        text: params.text,
        html: params.html,
      });
      if (error) {
        console.warn('[Mailer:Resend] API rejected email:', error.message);
        return { deliveryMode: 'SIMULATED_CONSOLE' };
      }
      return { deliveryMode: 'RESEND' };
    } catch (err) {
      console.warn('[Mailer:Resend] Failed to send email:', err);
      return { deliveryMode: 'SIMULATED_CONSOLE' };
    }
  }

  console.log(`[Mailer:ConsoleFallback] ${params.consoleTag} -> ${params.to}`);
  return { deliveryMode: 'SIMULATED_CONSOLE' };
}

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

  await dispatchEmail({
    to: workEmail,
    subject,
    text,
    consoleTag: `Audit receipt | ${referenceId}`,
  });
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

  await dispatchEmail({
    to: ADMIN_ALERT_EMAIL,
    subject,
    text,
    consoleTag: `SOC Admin intake | ${record.referenceId} (${record.org})`,
  });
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

  await dispatchEmail({
    to: ADMIN_ALERT_EMAIL,
    subject,
    text,
    consoleTag: `Threat alert | ${event.vector} (${event.ip})`,
  });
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
}): Promise<{ deliveryMode: DeliveryMode }> {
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

  return dispatchEmail({
    to: params.email,
    subject,
    text: plainLines.join('\n'),
    html,
    consoleTag: `Security Log Report (${params.events.length} events)`,
  });
}
