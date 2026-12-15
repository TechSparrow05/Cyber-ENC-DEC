import type { Session } from '@supabase/supabase-js';
import {
  Fragment,
  useCallback,
  useEffect,
  useState,
  type FormEvent,
} from 'react';
import { Link } from 'react-router-dom';
import type { AgentReleaseInfo } from '../components/EndpointAgentCard';
import { supabase } from '../lib/supabase';

interface AttackLogRow {
  id: string;
  event_id: string;
  level: string;
  stage: string;
  client_ip: string;
  detail: string;
  risk_score: number;
  attack_phase?: string | null;
  node_id?: string | null;
  node_label?: string | null;
  evidence?: Record<string, unknown> | null;
  created_at: string;
}

interface QuarantineRow {
  ip: string;
  blockedUntil: string;
  remainingSec?: number;
  remainingSeconds?: number;
}

interface AuditRow {
  id: string;
  reference_id: string;
  full_name: string;
  email: string;
  organization: string;
  status: string;
  created_at: string;
}

interface LiveNodeTelemetry {
  cpuPct: number;
  ramUsedPct: number;
  diskUsedPct: number;
  uptimeSec: number;
  filesPerSec: number;
  updatedAt: string;
}

interface EndpointNodeRow {
  id: string;
  label: string;
  hostname: string | null;
  os_info: string | null;
  cpu_model: string | null;
  cpu_cores: number | null;
  ram_total_gb: number | null;
  ram_used_pct: number | null;
  disk_used_pct: number | null;
  local_ip: string | null;
  watched_path: string | null;
  status: 'PENDING' | 'ONLINE' | 'OFFLINE' | 'REVOKED';
  last_seen_at: string | null;
  liveTelemetry?: LiveNodeTelemetry | null;
  totalFiles: number;
  modifiedFiles: number;
  sensitiveFiles: number;
}

interface EndpointFileRow {
  id: string;
  relative_path: string;
  file_name: string;
  size_bytes: number;
  permissions: string | null;
  sha256: string;
  integrity_status: 'VERIFIED' | 'MODIFIED' | 'SENSITIVE_EXPOSED';
  risk_flag: string | null;
  updated_at: string;
}

interface ReportDispatchRow {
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

interface SocToast {
  id: string;
  tone: 'emerald' | 'amber' | 'crimson';
  message: string;
}

const PHASE_FILTERS = [
  'ALL',
  'RANSOMWARE_BURST',
  'TAMPER_EXECUTION',
  'RECON_EXPOSURE',
  'RESOURCE_ANOMALY',
  'NETWORK_INTRUSION',
] as const;

type MediaCategory = 'image' | 'audio' | 'video' | 'text' | 'other';

function getMediaCategory(fileName: string): MediaCategory {
  const ext = fileName.split('.').pop()?.toLowerCase() || '';
  if (['png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'bmp', 'ico'].includes(ext)) {
    return 'image';
  }
  if (['mp3', 'wav', 'ogg', 'm4a', 'flac', 'aac'].includes(ext)) {
    return 'audio';
  }
  if (['mp4', 'webm', 'mov'].includes(ext)) {
    return 'video';
  }
  if (
    [
      'txt',
      'md',
      'json',
      'ts',
      'tsx',
      'js',
      'jsx',
      'css',
      'html',
      'xml',
      'csv',
      'log',
      'yml',
      'yaml',
      'sql',
      'py',
      'sh',
      'ps1',
    ].includes(ext)
  ) {
    return 'text';
  }
  return 'other';
}

function formatLoggedTime(iso?: string | null): string {
  if (!iso) return '--';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '--';
  return d.toLocaleString(undefined, {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: true,
  });
}

function getPhaseBadgeClass(phase: string): string {
  switch (phase) {
    case 'RANSOMWARE_BURST':
    case 'TAMPER_EXECUTION':
      return 'border-crimsonAlert/45 bg-crimsonAlert/15 text-crimsonAlert';
    case 'RECON_EXPOSURE':
    case 'RESOURCE_ANOMALY':
      return 'border-amber-400/45 bg-amber-400/15 text-amber-400';
    default:
      return 'border-white/20 bg-obsidian text-zinc-200';
  }
}

export function SocDashboard() {
  const [session, setSession] = useState<Session | null>(null);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [authError, setAuthError] = useState('');
  const [authLoading, setAuthLoading] = useState(false);

  const [tab, setTab] = useState<
    'attack-logs' | 'endpoints' | 'reports' | 'quarantine' | 'audits'
  >('attack-logs');
  const [phaseFilter, setPhaseFilter] = useState('ALL');
  const [expandedLogId, setExpandedLogId] = useState<string | null>(null);

  const [autoRefresh, setAutoRefresh] = useState(true);
  const [lastSynced, setLastSynced] = useState('--:--:--');
  const [attackLogs, setAttackLogs] = useState<AttackLogRow[]>([]);
  const [liveAttackNodes, setLiveAttackNodes] = useState<Record<string, string>>(
    {}
  );
  const [quarantines, setQuarantines] = useState<QuarantineRow[]>([]);
  const [audits, setAudits] = useState<AuditRow[]>([]);
  const [reports, setReports] = useState<ReportDispatchRow[]>([]);

  // Toasts
  const [toasts, setToasts] = useState<SocToast[]>([]);

  // Endpoints & FIM state
  const [nodes, setNodes] = useState<EndpointNodeRow[]>([]);
  const [cpuHistory, setCpuHistory] = useState<Record<string, number[]>>({});
  const [confirmRemoveNodeId, setConfirmRemoveNodeId] = useState<string | null>(
    null
  );
  const [releaseInfo, setReleaseInfo] = useState<AgentReleaseInfo | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [nodeFiles, setNodeFiles] = useState<EndpointFileRow[]>([]);
  const [fileSearch, setFileSearch] = useState('');
  const [fileStatusFilter, setFileStatusFilter] = useState('ALL');
  const [fileTypeFilter, setFileTypeFilter] = useState<'ALL' | MediaCategory>('ALL');
  const [copiedHashId, setCopiedHashId] = useState<string | null>(null);
  const [previewState, setPreviewState] = useState<{
    file: EndpointFileRow;
    category: MediaCategory;
    objectUrl?: string;
    textContent?: string;
    error?: string;
    loading: boolean;
  } | null>(null);

  // Enroll modal state
  const [enrollOpen, setEnrollOpen] = useState(false);
  const [enrollLabel, setEnrollLabel] = useState('Client-Dev-Workstation');
  const [enrollResult, setEnrollResult] = useState<{
    enrollmentKey: string;
    cliCommand: string;
    exeCommand: string;
    downloadUrl: string;
  } | null>(null);
  const [copiedKey, setCopiedKey] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState<'exe' | 'cli' | null>(null);

  // Quick-Dispatch Report bar state
  const [quickEmail, setQuickEmail] = useState('');
  const [quickNodeId, setQuickNodeId] = useState('');
  const [quickPhase, setQuickPhase] = useState('ALL');
  const [sendingReportId, setSendingReportId] = useState<string | null>(null);

  const pushToast = useCallback(
    (tone: SocToast['tone'], message: string) => {
      const id = Math.random().toString(16).slice(2, 10);
      setToasts((prev) => [...prev.slice(-4), { id, tone, message }]);
      window.setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 5000);
    },
    []
  );

  useEffect(() => {
    if (!supabase) return;
    void supabase.auth.getSession().then(({ data }) => {
      setSession(data.session);
    });
    const {
      data: { subscription },
    } = supabase.auth.onAuthStateChange((_evt, nextSession) => {
      setSession(nextSession);
    });
    return () => subscription.unsubscribe();
  }, []);

  useEffect(() => {
    fetch('/api/agent/release-info')
      .then((r) => (r.ok ? r.json() : null))
      .then((d: AgentReleaseInfo | null) => {
        if (d) setReleaseInfo(d);
      })
      .catch(() => {
        // Ignore
      });
  }, []);

  const fetchNodeFiles = useCallback(
    async (nodeId: string) => {
      if (!session?.access_token) return;
      const res = await fetch(
        `/api/soc/nodes/${encodeURIComponent(nodeId)}/files`,
        {
          headers: { Authorization: `Bearer ${session.access_token}` },
        }
      );
      if (res.ok) {
        const d = (await res.json()) as { files: EndpointFileRow[] };
        setNodeFiles(d.files || []);
      }
    },
    [session]
  );

  const fetchSocData = useCallback(async () => {
    if (!session?.access_token) return;
    const headers = { Authorization: `Bearer ${session.access_token}` };

    try {
      const [logRes, qRes, aRes, nRes, rRes] = await Promise.all([
        fetch(`/api/soc/attack-logs?phase=${phaseFilter}`, { headers }),
        fetch('/api/soc/quarantine', { headers }),
        fetch('/api/soc/audits', { headers }),
        fetch('/api/soc/nodes', { headers }),
        fetch('/api/soc/reports', { headers }),
      ]);

      if (logRes.ok) {
        const d = (await logRes.json()) as { logs: AttackLogRow[] };
        setAttackLogs(d.logs || []);
      }
      if (qRes.ok) {
        const d = (await qRes.json()) as { quarantines: QuarantineRow[] };
        setQuarantines(d.quarantines || []);
      }
      if (aRes.ok) {
        const d = (await aRes.json()) as { audits: AuditRow[] };
        setAudits(d.audits || []);
      }
      if (nRes.ok) {
        const d = (await nRes.json()) as { nodes: EndpointNodeRow[] };
        setNodes(d.nodes || []);
      }
      if (rRes.ok) {
        const d = (await rRes.json()) as { reports: ReportDispatchRow[] };
        setReports(d.reports || []);
      }
      setLastSynced(new Date().toISOString().split('T')[1].slice(0, 8));
    } catch {
      // Ignore transient polling failures
    }
  }, [phaseFilter, session]);

  useEffect(() => {
    if (!session?.access_token) return;
    let active = true;
    const headers = { Authorization: `Bearer ${session.access_token}` };

    const loadAll = () => {
      Promise.all([
        fetch(`/api/soc/attack-logs?phase=${phaseFilter}`, { headers }),
        fetch('/api/soc/quarantine', { headers }),
        fetch('/api/soc/audits', { headers }),
        fetch('/api/soc/nodes', { headers }),
        fetch('/api/soc/reports', { headers }),
      ])
        .then(async ([logRes, qRes, aRes, nRes, rRes]) => {
          if (!active) return;
          if (logRes.ok) {
            const d = (await logRes.json()) as { logs: AttackLogRow[] };
            setAttackLogs(d.logs || []);
          }
          if (qRes.ok) {
            const d = (await qRes.json()) as { quarantines: QuarantineRow[] };
            setQuarantines(d.quarantines || []);
          }
          if (aRes.ok) {
            const d = (await aRes.json()) as { audits: AuditRow[] };
            setAudits(d.audits || []);
          }
          if (nRes.ok) {
            const d = (await nRes.json()) as { nodes: EndpointNodeRow[] };
            setNodes(d.nodes || []);
          }
          if (rRes.ok) {
            const d = (await rRes.json()) as { reports: ReportDispatchRow[] };
            setReports(d.reports || []);
          }
          setLastSynced(new Date().toISOString().split('T')[1].slice(0, 8));
        })
        .catch(() => {
          // Ignore transient polling failures
        });

      if (selectedNodeId) {
        void fetchNodeFiles(selectedNodeId);
      }
    };

    loadAll();

    if (!autoRefresh) {
      return () => {
        active = false;
      };
    }

    const pollTimer = window.setInterval(loadAll, 3000);
    const sse = new EventSource('/api/telemetry/stream');

    sse.addEventListener('node_tick', (e) => {
      if (!active) return;
      try {
        const tick = JSON.parse((e as MessageEvent).data) as LiveNodeTelemetry & {
          nodeId: string;
        };
        setNodes((prev) =>
          prev.map((n) =>
            n.id === tick.nodeId
              ? {
                  ...n,
                  status: 'ONLINE',
                  ram_used_pct: tick.ramUsedPct,
                  disk_used_pct: tick.diskUsedPct,
                  liveTelemetry: tick,
                }
              : n
          )
        );
        setCpuHistory((prev) => ({
          ...prev,
          [tick.nodeId]: [...(prev[tick.nodeId] || []).slice(-29), tick.cpuPct],
        }));
      } catch {
        // Ignore
      }
    });

    sse.addEventListener('attack_phase', (e) => {
      if (!active) return;
      try {
        const evt = JSON.parse((e as MessageEvent).data) as {
          id?: string;
          level?: string;
          stage?: string;
          ip?: string;
          detail?: string;
          riskScore?: number;
          attackPhase?: string | null;
          nodeId?: string | null;
          nodeLabel?: string | null;
          evidence?: Record<string, unknown> | null;
          timestamp?: string;
        };
        const phase = evt.attackPhase || 'TAMPER_EXECUTION';
        const newRow: AttackLogRow = {
          id: evt.id || `sse-${Date.now()}`,
          event_id: evt.id || `sse-${Date.now()}`,
          level: evt.level || 'ISOLATED',
          stage: evt.stage || `PHASE_${phase}`,
          client_ip: evt.ip || '--',
          detail: evt.detail || `Attack phase ${phase} detected`,
          risk_score: evt.riskScore ?? 100,
          attack_phase: phase,
          node_id: evt.nodeId ?? null,
          node_label: evt.nodeLabel ?? null,
          evidence: evt.evidence ?? null,
          created_at: evt.timestamp || new Date().toISOString(),
        };

        setAttackLogs((prev) => {
          const exists = prev.some(
            (l) =>
              String(l.id) === String(newRow.id) ||
              (l.event_id && l.event_id === newRow.event_id)
          );
          if (exists) return prev;
          if (phaseFilter !== 'ALL' && phaseFilter !== phase) return prev;
          return [newRow, ...prev].slice(0, 100);
        });

        if (evt.nodeId) {
          setLiveAttackNodes((prev) => ({
            ...prev,
            [evt.nodeId!]: phase,
          }));
        }

        pushToast(
          evt.level === 'ISOLATED' ? 'crimson' : 'amber',
          `[${phase}] ${evt.nodeLabel ? `${evt.nodeLabel}: ` : ''}${newRow.detail}`
        );
      } catch {
        // Ignore malformed SSE payload
      }
      loadAll();
    });

    sse.addEventListener('log_removed', (e) => {
      if (!active) return;
      try {
        const { id } = JSON.parse((e as MessageEvent).data) as { id: string };
        setAttackLogs((prev) => {
          const next = prev.filter(
            (l) => String(l.id) !== id && l.event_id !== id
          );
          const activeNodeIds = new Set(
            next.map((l) => l.node_id).filter(Boolean) as string[]
          );
          setLiveAttackNodes((curr) => {
            const updated: Record<string, string> = {};
            for (const [nid, ph] of Object.entries(curr)) {
              if (activeNodeIds.has(nid)) updated[nid] = ph;
            }
            return updated;
          });
          return next;
        });
      } catch {
        // Ignore
      }
    });

    sse.addEventListener('node_removed', (e) => {
      if (!active) return;
      try {
        const { id } = JSON.parse((e as MessageEvent).data) as { id: string };
        setNodes((prev) => prev.filter((n) => n.id !== id));
        if (selectedNodeId === id) {
          setSelectedNodeId(null);
          setNodeFiles([]);
        }
      } catch {
        // Ignore
      }
    });

    sse.addEventListener('fim_file_removed', (e) => {
      if (!active) return;
      try {
        const { nodeId, fileId } = JSON.parse((e as MessageEvent).data) as {
          nodeId: string;
          fileId: string;
        };
        if (selectedNodeId === nodeId) {
          setNodeFiles((prev) => prev.filter((f) => f.id !== fileId));
        }
      } catch {
        // Ignore
      }
    });

    sse.addEventListener('report_update', (e) => {
      if (!active) return;
      try {
        const row = JSON.parse((e as MessageEvent).data) as ReportDispatchRow;
        if (row.requested_by === 'USER_REQUEST' && row.status === 'PENDING') {
          pushToast(
            'amber',
            `New report request from ${row.recipient_email}`
          );
        }
      } catch {
        // Ignore
      }
      loadAll();
    });

    sse.addEventListener('report_removed', (e) => {
      if (!active) return;
      try {
        const { id } = JSON.parse((e as MessageEvent).data) as { id: string };
        setReports((prev) => prev.filter((r) => r.id !== id));
      } catch {
        // Ignore
      }
    });

    return () => {
      active = false;
      window.clearInterval(pollTimer);
      sse.close();
    };
  }, [autoRefresh, fetchNodeFiles, phaseFilter, pushToast, selectedNodeId, session]);

  const handleSignIn = async (e: FormEvent) => {
    e.preventDefault();
    if (!supabase) {
      setAuthError('Supabase client is not configured.');
      return;
    }
    setAuthError('');
    setAuthLoading(true);
    const { error } = await supabase.auth.signInWithPassword({
      email,
      password,
    });
    if (error) {
      setAuthError(error.message);
    }
    setAuthLoading(false);
  };

  const handleSignOut = async () => {
    if (supabase) {
      await supabase.auth.signOut();
    }
    setSession(null);
  };

  const handleReleaseIp = async (ip: string) => {
    if (!session?.access_token) return;
    await fetch('/api/soc/quarantine/release', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${session.access_token}`,
      },
      body: JSON.stringify({ ip }),
    });
    pushToast('emerald', `Released quarantine for ${ip}`);
    void fetchSocData();
  };

  const handleAuditStatusChange = async (id: string, status: string) => {
    if (!session?.access_token) return;
    await fetch(`/api/soc/audits/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${session.access_token}`,
      },
      body: JSON.stringify({ status }),
    });
    void fetchSocData();
  };

  const handleEnrollNode = async (e: FormEvent) => {
    e.preventDefault();
    if (!session?.access_token) return;
    const res = await fetch('/api/soc/nodes/enroll', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${session.access_token}`,
      },
      body: JSON.stringify({ label: enrollLabel }),
    });
    if (res.ok) {
      const data = (await res.json()) as {
        enrollmentKey: string;
        cliCommand: string;
        exeCommand: string;
        downloadUrl: string;
      };
      setEnrollResult(data);
      void fetchSocData();
    }
  };

  const handleRevokeNode = async (nodeId: string) => {
    if (!session?.access_token) return;
    await fetch(`/api/soc/nodes/${encodeURIComponent(nodeId)}/revoke`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${session.access_token}` },
    });
    pushToast('amber', 'Endpoint node access revoked');
    void fetchSocData();
  };

  const handleRemoveNode = async (nodeId: string) => {
    if (!session?.access_token) return;
    const res = await fetch(`/api/soc/nodes/${encodeURIComponent(nodeId)}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${session.access_token}` },
    });
    if (res.ok) {
      setConfirmRemoveNodeId(null);
      setNodes((prev) => prev.filter((n) => n.id !== nodeId));
      if (selectedNodeId === nodeId) {
        setSelectedNodeId(null);
        setNodeFiles([]);
      }
      pushToast('emerald', 'Endpoint node removed');
    }
  };

  const handleRemoveFimFile = async (nodeId: string, fileId: string) => {
    if (!session?.access_token) return;
    const res = await fetch(
      `/api/soc/nodes/${encodeURIComponent(nodeId)}/files/${encodeURIComponent(fileId)}`,
      {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${session.access_token}` },
      }
    );
    if (res.ok) {
      setNodeFiles((prev) => prev.filter((f) => f.id !== fileId));
      pushToast('emerald', 'FIM file entry removed');
    }
  };

  const closePreview = () => {
    if (previewState?.objectUrl) {
      URL.revokeObjectURL(previewState.objectUrl);
    }
    setPreviewState(null);
  };

  const handleViewFimFile = async (nodeId: string, file: EndpointFileRow) => {
    if (!session?.access_token) return;
    const category = getMediaCategory(file.file_name);
    setPreviewState({ file, category, loading: true });

    try {
      const res = await fetch(
        `/api/soc/nodes/${encodeURIComponent(nodeId)}/files/${encodeURIComponent(file.id)}/preview`,
        {
          headers: { Authorization: `Bearer ${session.access_token}` },
        }
      );

      if (!res.ok) {
        const errBody = (await res.json().catch(() => ({}))) as {
          error?: string;
        };
        setPreviewState({
          file,
          category,
          loading: false,
          error: errBody.error || `Unable to preview file (HTTP ${res.status}).`,
        });
        return;
      }

      if (category === 'text') {
        const rawText = await res.text();
        setPreviewState({
          file,
          category,
          loading: false,
          textContent: rawText.slice(0, 500_000),
        });
      } else {
        const blob = await res.blob();
        const objectUrl = URL.createObjectURL(blob);
        setPreviewState({
          file,
          category,
          loading: false,
          objectUrl,
        });
      }
    } catch {
      setPreviewState({
        file,
        category,
        loading: false,
        error: 'Network error while fetching file preview.',
      });
    }
  };

  const handleRemoveAttackLog = async (logId: string) => {
    if (!session?.access_token) return;
    const res = await fetch(
      `/api/soc/attack-logs/${encodeURIComponent(logId)}`,
      {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${session.access_token}` },
      }
    );
    if (res.ok) {
      setAttackLogs((prev) =>
        prev.filter((l) => String(l.id) !== logId && l.event_id !== logId)
      );
      pushToast('emerald', 'Attack log entry removed');
    }
  };

  const handleSendReport = async (params: {
    reportId?: string;
    email: string;
    nodeId?: string;
    filterPhase?: string;
  }) => {
    if (!session?.access_token || !params.email.includes('@')) return;
    setSendingReportId(params.reportId || 'quick');
    try {
      const res = await fetch('/api/soc/reports/send', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${session.access_token}`,
        },
        body: JSON.stringify(params),
      });
      if (res.ok) {
        const data = (await res.json()) as {
          email: string;
          eventCount: number;
        };
        pushToast(
          'emerald',
          `Log report sent to ${data.email} (${data.eventCount} events)`
        );
        if (!params.reportId) setQuickEmail('');
        void fetchSocData();
      }
    } finally {
      setSendingReportId(null);
    }
  };

  const handleRemoveReport = async (id: string) => {
    if (!session?.access_token) return;
    const res = await fetch(`/api/soc/reports/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${session.access_token}` },
    });
    if (res.ok) {
      setReports((prev) => prev.filter((r) => r.id !== id));
      pushToast('emerald', 'Report dispatch record removed');
    }
  };

  const handleExportCsv = async () => {
    if (!session?.access_token) return;
    const res = await fetch('/api/soc/export/events.csv', {
      headers: { Authorization: `Bearer ${session.access_token}` },
    });
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'cyber-enc-dec-attack-logs.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  if (!session) {
    return (
      <main className="relative z-10 flex min-h-screen items-center justify-center px-4 pt-20 pb-12">
        <div className="editorial-card w-full max-w-md rounded-xl p-6 sm:p-8">
          <div className="relative z-10">
            <div className="mb-2 font-mono text-[10px] tracking-widest text-emeraldSignal">
              JWKS-PROTECTED // ADMIN SOC
            </div>
            <h1 className="mb-2 font-display text-2xl font-bold text-white">
              SOC Operations Sign-In
            </h1>
            <p className="mb-6 text-xs text-zinc-400">
              Authenticate with Supabase Auth to obtain a JWKS-verified Bearer
              token for /api/soc/*.
            </p>

            {authError && (
              <div className="mb-4 rounded border border-crimsonAlert/40 bg-crimsonAlert/10 px-3 py-2 font-mono text-xs text-crimsonAlert">
                {authError}
              </div>
            )}

            <form onSubmit={(e) => void handleSignIn(e)} className="space-y-4">
              <div className="input-shell rounded-md border border-hairline bg-obsidian px-3 py-2">
                <label
                  htmlFor="soc-email"
                  className="mb-1 block font-mono text-[10px] text-zinc-500"
                >
                  ADMIN EMAIL
                </label>
                <input
                  id="soc-email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="w-full bg-transparent text-sm text-white focus:outline-none"
                />
                <div className="input-beam" />
              </div>

              <div className="input-shell rounded-md border border-hairline bg-obsidian px-3 py-2">
                <label
                  htmlFor="soc-password"
                  className="mb-1 block font-mono text-[10px] text-zinc-500"
                >
                  PASSWORD
                </label>
                <input
                  id="soc-password"
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full bg-transparent text-sm text-white focus:outline-none"
                />
                <div className="input-beam" />
              </div>

              <button
                type="submit"
                disabled={authLoading}
                className="w-full cursor-pointer rounded-md bg-[#FAFAFA] py-2.5 font-mono text-xs font-semibold text-obsidian hover:bg-zinc-200 disabled:opacity-60"
              >
                {authLoading ? 'Verifying JWKS...' : 'Sign In to SOC'}
              </button>
            </form>

            <div className="mt-6 border-t border-hairline pt-4">
              <Link
                to="/"
                className="font-mono text-xs text-zinc-400 hover:text-white"
              >
                ← Return to Console
              </Link>
            </div>
          </div>
        </div>
        {/* FIM Media & Text Preview Modal */}
      {previewState && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/85 p-4 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
          onClick={closePreview}
        >
          <div
            className="w-full max-w-3xl rounded-xl border border-hairline bg-carbon p-5 shadow-2xl sm:p-6"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-4 flex items-start justify-between gap-4 border-b border-hairline pb-3">
              <div className="min-w-0 font-mono">
                <div className="text-[10px] tracking-widest text-emeraldSignal uppercase">
                  FIM MEDIA &amp; TEXT VIEWER // {previewState.category}
                </div>
                <h3 className="mt-1 truncate text-sm font-bold text-white">
                  {previewState.file.relative_path}
                </h3>
                <div className="mt-1 truncate text-[10px] text-zinc-500">
                  {previewState.file.size_bytes}B · SHA256:{' '}
                  {previewState.file.sha256}
                </div>
              </div>
              <button
                type="button"
                onClick={closePreview}
                className="shrink-0 cursor-pointer rounded border border-hairline bg-obsidian px-3 py-1 font-mono text-xs text-zinc-300 hover:text-white"
              >
                CLOSE
              </button>
            </div>

            {previewState.loading ? (
              <div className="py-12 text-center font-mono text-xs text-zinc-400">
                Decrypting &amp; streaming preview...
              </div>
            ) : previewState.error ? (
              <div className="rounded-lg border border-crimsonAlert/40 bg-crimsonAlert/10 p-4 font-mono text-xs text-crimsonAlert">
                {previewState.error}
              </div>
            ) : previewState.category === 'image' && previewState.objectUrl ? (
              <div className="flex justify-center rounded-lg border border-hairline bg-obsidian p-3">
                <img
                  src={previewState.objectUrl}
                  alt={previewState.file.file_name}
                  className="max-h-[65vh] rounded object-contain"
                />
              </div>
            ) : previewState.category === 'video' && previewState.objectUrl ? (
              <video
                src={previewState.objectUrl}
                controls
                autoPlay
                className="max-h-[65vh] w-full rounded-lg border border-hairline bg-black"
              />
            ) : previewState.category === 'audio' && previewState.objectUrl ? (
              <div className="rounded-lg border border-hairline bg-obsidian p-6">
                <audio
                  src={previewState.objectUrl}
                  controls
                  autoPlay
                  className="w-full"
                />
              </div>
            ) : previewState.category === 'text' ? (
              <pre className="max-h-[65vh] overflow-auto rounded-lg border border-hairline bg-obsidian p-4 font-mono text-xs leading-relaxed whitespace-pre-wrap text-zinc-200">
                {previewState.textContent}
              </pre>
            ) : null}
          </div>
        </div>
      )}
    </main>
    );
  }

  const pendingReports = reports.filter((r) => r.status === 'PENDING').length;
  const filteredFiles = nodeFiles.filter((f) => {
    const matchesStatus =
      fileStatusFilter === 'ALL' || f.integrity_status === fileStatusFilter;
    const matchesType =
      fileTypeFilter === 'ALL' || getMediaCategory(f.file_name) === fileTypeFilter;
    const matchesSearch =
      !fileSearch.trim() ||
      f.relative_path.toLowerCase().includes(fileSearch.toLowerCase());
    return matchesStatus && matchesType && matchesSearch;
  });

  return (
    <main className="relative z-10 mx-auto min-h-screen max-w-6xl px-4 pt-24 pb-16 sm:px-6">
      {/* Real-Time Toast Notification Center */}
      {toasts.length > 0 && (
        <div className="fixed top-20 right-4 z-50 flex w-80 flex-col gap-2 sm:right-6">
          {toasts.map((toast) => (
            <div
              key={toast.id}
              className={`flex items-center justify-between gap-2 rounded-lg border px-3.5 py-2.5 font-mono text-xs shadow-2xl backdrop-blur-xl ${
                toast.tone === 'emerald'
                  ? 'border-emeraldSignal/45 bg-carbon/95 text-emeraldSignal'
                  : toast.tone === 'amber'
                    ? 'border-amber-400/45 bg-carbon/95 text-amber-400'
                    : 'border-crimsonAlert/45 bg-carbon/95 text-crimsonAlert'
              }`}
            >
              <span>
                {toast.tone === 'emerald' ? '✓ ' : '• '}
                {toast.message}
              </span>
              <button
                type="button"
                onClick={() =>
                  setToasts((prev) => prev.filter((t) => t.id !== toast.id))
                }
                className="cursor-pointer text-[10px] text-zinc-400 hover:text-white"
              >
                ✕
              </button>
            </div>
          ))}
        </div>
      )}

      <div className="mb-8 flex flex-wrap items-center justify-between gap-4">
        <div>
          <span className="font-mono text-[11px] tracking-widest text-emeraldSignal">
            JWKS AUTHENTICATED // {session.user.email}
          </span>
          <h1 className="mt-1 font-display text-3xl font-bold text-white">
            SOC Operations &amp; Audit Console
          </h1>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="font-mono text-[10px] text-zinc-500">
            SYNC: {lastSynced} UTC
          </span>
          <button
            type="button"
            onClick={() => setAutoRefresh((prev) => !prev)}
            className={`cursor-pointer rounded-md border px-3 py-2 font-mono text-xs transition-colors ${
              autoRefresh
                ? 'border-emeraldSignal/40 bg-emeraldSignal/10 text-emeraldSignal'
                : 'border-hairline bg-carbon text-zinc-400 hover:text-white'
            }`}
          >
            {autoRefresh ? 'AUTO-REFRESH: ON' : 'AUTO-REFRESH: OFF'}
          </button>
          <button
            type="button"
            onClick={() => void fetchSocData()}
            className="cursor-pointer rounded-md border border-hairline bg-carbon px-3 py-2 font-mono text-xs text-zinc-300 hover:border-white/30 hover:text-white"
          >
            Refresh
          </button>
          <Link
            to="/"
            className="rounded-md border border-hairline bg-carbon px-4 py-2 font-mono text-xs text-zinc-300 hover:text-white"
          >
            ← Console
          </Link>
          <button
            type="button"
            onClick={() => void handleSignOut()}
            className="cursor-pointer rounded-md border border-hairline bg-obsidian px-4 py-2 font-mono text-xs text-zinc-300 hover:border-white/30 hover:text-white"
          >
            Sign Out
          </button>
        </div>
      </div>

      {/* Top KPI Strip */}
      <div className="mb-8 grid grid-cols-2 gap-4 lg:grid-cols-4">
        <div className="editorial-card rounded-xl p-5">
          <div className="font-mono text-[10px] text-zinc-500">
            ATTACK PHASES LOGGED
          </div>
          <div className="mt-2 font-mono text-xl font-bold text-crimsonAlert">
            {attackLogs.length}
          </div>
        </div>
        <div className="editorial-card rounded-xl p-5">
          <div className="font-mono text-[10px] text-zinc-500">
            ACTIVE QUARANTINES
          </div>
          <div className="mt-2 font-mono text-xl font-bold text-white">
            {quarantines.length}
          </div>
        </div>
        <div className="editorial-card rounded-xl p-5">
          <div className="font-mono text-[10px] text-zinc-500">
            CONNECTED ENDPOINTS
          </div>
          <div className="mt-2 font-mono text-xl font-bold text-emeraldSignal">
            {nodes.filter((n) => n.status === 'ONLINE').length} / {nodes.length}
          </div>
        </div>
        <div className="editorial-card rounded-xl p-5">
          <div className="font-mono text-[10px] text-zinc-500">
            PENDING USER REPORTS
          </div>
          <div className="mt-2 font-mono text-xl font-bold text-amber-400">
            {pendingReports}
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex flex-wrap rounded-md border border-hairline bg-carbon p-1 font-mono text-xs">
          {(
            [
              { id: 'attack-logs', label: 'Attack Logs' },
              { id: 'endpoints', label: 'Endpoints & FIM' },
              { id: 'reports', label: `User Reports (${pendingReports})` },
              { id: 'quarantine', label: 'Quarantines' },
              { id: 'audits', label: 'Audits' },
            ] as const
          ).map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setTab(t.id)}
              className={`cursor-pointer rounded px-3 py-1.5 uppercase transition-colors ${
                tab === t.id
                  ? 'bg-white font-semibold text-obsidian'
                  : 'text-zinc-400 hover:text-white'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        {tab === 'attack-logs' && (
          <button
            type="button"
            onClick={() => void handleExportCsv()}
            className="cursor-pointer rounded-md border border-hairline bg-obsidian px-3 py-1.5 font-mono text-xs text-zinc-200 hover:border-white/30"
          >
            Export CSV
          </button>
        )}

        {tab === 'endpoints' && (
          <button
            type="button"
            onClick={() => {
              setEnrollResult(null);
              setEnrollOpen(true);
            }}
            className="cursor-pointer rounded-md bg-[#FAFAFA] px-4 py-2 font-mono text-xs font-semibold text-obsidian hover:bg-zinc-200"
          >
            + Enroll Client Node
          </button>
        )}
      </div>

      {/* TAB 1: HIGHLIGHTED ATTACK-PHASE-ONLY LOGS */}
      {tab === 'attack-logs' && (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-1.5 font-mono text-[11px]">
            {PHASE_FILTERS.map((phase) => (
              <button
                key={phase}
                type="button"
                onClick={() => setPhaseFilter(phase)}
                className={`cursor-pointer rounded border px-2.5 py-1 transition-colors ${
                  phaseFilter === phase
                    ? 'border-white bg-white font-semibold text-obsidian'
                    : 'border-hairline bg-carbon text-zinc-400 hover:text-white'
                }`}
              >
                {phase}
              </button>
            ))}
          </div>

          <div className="editorial-card overflow-x-auto rounded-xl">
            <table className="w-full text-left font-mono text-xs">
              <thead className="border-b border-hairline text-[10px] text-zinc-500 uppercase">
                <tr>
                  <th className="px-4 py-3">Logged At</th>
                  <th className="px-4 py-3">Attack Phase</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Source / Node</th>
                  <th className="px-4 py-3">Detail</th>
                  <th className="px-4 py-3">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {attackLogs.length === 0 ? (
                  <tr>
                    <td
                      colSpan={6}
                      className="px-4 py-8 text-center text-zinc-500"
                    >
                      No attack-phase events recorded. Healthy 1s ticks are
                      excluded.
                    </td>
                  </tr>
                ) : (
                  attackLogs.map((log) => {
                    const rowId = String(log.id || log.event_id);
                    const phaseName = log.attack_phase || 'NETWORK_INTRUSION';
                    const isExpanded = expandedLogId === rowId;

                    return (
                      <Fragment key={rowId}>
                        <tr>
                          <td
                            className="whitespace-nowrap px-4 py-3 text-[11px] text-zinc-400"
                            title={log.created_at}
                          >
                            {formatLoggedTime(log.created_at)}
                          </td>
                          <td className="px-4 py-3">
                            <span
                              className={`rounded border px-2 py-0.5 text-[10px] font-semibold ${getPhaseBadgeClass(phaseName)}`}
                            >
                              {phaseName}
                            </span>
                          </td>
                          <td
                            className={`px-4 py-3 font-semibold ${
                              log.level === 'ISOLATED'
                                ? 'text-crimsonAlert'
                                : 'text-amber-400'
                            }`}
                          >
                            {log.level}
                          </td>
                          <td className="px-4 py-3 text-zinc-300">
                            {log.node_label || log.client_ip}
                          </td>
                          <td className="px-4 py-3 text-zinc-300">
                            {log.detail}
                          </td>
                          <td className="px-4 py-3">
                            <div className="flex items-center gap-2">
                              {log.evidence && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    setExpandedLogId(isExpanded ? null : rowId)
                                  }
                                  className="cursor-pointer rounded border border-hairline bg-obsidian px-2 py-1 text-[10px] text-zinc-300 hover:text-white"
                                >
                                  {isExpanded ? 'Hide' : 'Inspect Forensics'}
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() =>
                                  void handleRemoveAttackLog(rowId)
                                }
                                className="cursor-pointer rounded border border-crimsonAlert/40 bg-crimsonAlert/10 px-2 py-1 text-[10px] text-crimsonAlert hover:bg-crimsonAlert/20"
                              >
                                Remove
                              </button>
                            </div>
                          </td>
                        </tr>
                        {isExpanded && log.evidence && (
                          <tr className="bg-obsidian/80">
                            <td colSpan={6} className="px-4 py-3">
                              <pre className="overflow-x-auto text-[11px] text-zinc-300">
                                {JSON.stringify(log.evidence, null, 2)}
                              </pre>
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 2: ENDPOINTS & FIM (1s LIVE STREAM + REMOVE) */}
      {tab === 'endpoints' && (
        <div className="space-y-6">
          {nodes.length === 0 ? (
            <div className="editorial-card rounded-xl p-8 text-center font-mono text-xs text-zinc-400">
              No client nodes enrolled yet. Click &quot;+ Enroll Client
              Node&quot; to generate a one-time enrollment key and download the
              endpoint agent.
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              {nodes.map((node) => {
                const statusBadge =
                  node.status === 'ONLINE'
                    ? 'border-emeraldSignal/40 bg-emeraldSignal/10 text-emeraldSignal'
                    : node.status === 'REVOKED'
                      ? 'border-crimsonAlert/40 bg-crimsonAlert/10 text-crimsonAlert'
                      : node.status === 'PENDING'
                        ? 'border-amber-400/40 bg-amber-400/10 text-amber-400'
                        : 'border-hairline bg-obsidian text-zinc-400';

                const isSelected = selectedNodeId === node.id;
                const alerts = node.modifiedFiles + node.sensitiveFiles;
                const hasLiveAttack =
                  alerts > 0 ||
                  node.status === 'REVOKED' ||
                  Boolean(liveAttackNodes[node.id]) ||
                  attackLogs.some((l) => l.node_id === node.id);
                const live = node.liveTelemetry;
                const cpuSeries = cpuHistory[node.id] || [live?.cpuPct ?? 12];
                const sparkPts = cpuSeries
                  .map(
                    (val, idx) =>
                      `${(idx / Math.max(1, cpuSeries.length - 1)) * 80},${32 - (val / 100) * 28}`
                  )
                  .join(' ');

                return (
                  <div
                    key={node.id}
                    data-testid="endpoint-node-card"
                    data-threat-state={hasLiveAttack ? 'ATTACK' : 'LIVE'}
                    onClick={() => {
                      setSelectedNodeId(node.id);
                      void fetchNodeFiles(node.id);
                    }}
                    className={`editorial-card cursor-pointer rounded-xl p-5 transition-colors ${
                      hasLiveAttack
                        ? 'border-crimsonAlert/55 bg-crimsonAlert/[0.04]'
                        : isSelected
                          ? 'border-white/35'
                          : ''
                    }`}
                  >
                    <div className="relative z-10 space-y-3 font-mono text-xs">
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <div className="flex items-center gap-2">
                            <span className="text-sm font-bold text-white">
                              {node.label}
                            </span>
                            {node.status === 'ONLINE' &&
                              (hasLiveAttack ? (
                                <span className="inline-flex items-center gap-1 rounded border border-crimsonAlert/45 bg-crimsonAlert/15 px-1.5 py-0.5 text-[9px] font-semibold text-crimsonAlert">
                                  <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-crimsonAlert" />
                                  ATTACK DETECTED
                                </span>
                              ) : (
                                <span className="inline-flex items-center gap-1 rounded border border-emeraldSignal/30 bg-emeraldSignal/10 px-1.5 py-0.5 text-[9px] text-emeraldSignal">
                                  <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emeraldSignal" />
                                  LIVE • 1s
                                </span>
                              ))}
                          </div>
                          <div className="text-[11px] text-zinc-400">
                            {node.hostname || 'Awaiting registration'} •{' '}
                            {node.local_ip || '--'}
                          </div>
                        </div>
                        <div className="flex flex-col items-end gap-1">
                          <span
                            className={`rounded border px-2 py-0.5 text-[10px] font-semibold ${statusBadge}`}
                          >
                            {node.status}
                          </span>
                          {node.status === 'ONLINE' && (
                            <span className="text-[9px] text-zinc-500">
                              DAEMON: ACTIVE
                            </span>
                          )}
                        </div>
                      </div>

                      <div className="flex items-center justify-between gap-3 text-[11px] text-zinc-400">
                        <div className="min-w-0">
                          <div className="truncate">
                            CPU: {live ? `${live.cpuPct}%` : '--'} |{' '}
                            {node.cpu_cores ?? 0} cores
                          </div>
                          <div className="truncate">
                            SCOPE: {node.watched_path || '--'}
                          </div>
                          {live && (
                            <div className="text-emeraldSignal">
                              ACTIVITY: {live.filesPerSec} files/sec
                            </div>
                          )}
                        </div>
                        <svg
                          viewBox="0 0 80 34"
                          className="h-9 w-20 shrink-0 overflow-visible"
                        >
                          <polyline
                            fill="none"
                            stroke="#10B981"
                            strokeWidth="1.5"
                            points={sparkPts}
                          />
                        </svg>
                      </div>

                      <div className="grid grid-cols-2 gap-3 pt-1">
                        <div>
                          <div className="mb-1 flex justify-between text-[10px] text-zinc-500">
                            <span>RAM</span>
                            <span>
                              {live?.ramUsedPct ?? node.ram_used_pct ?? 0}%
                            </span>
                          </div>
                          <div className="h-1 w-full overflow-hidden rounded-full bg-obsidian">
                            <div
                              className="h-full bg-emeraldSignal transition-all duration-300"
                              style={{
                                width: `${live?.ramUsedPct ?? node.ram_used_pct ?? 0}%`,
                              }}
                            />
                          </div>
                        </div>
                        <div>
                          <div className="mb-1 flex justify-between text-[10px] text-zinc-500">
                            <span>DISK</span>
                            <span>
                              {live?.diskUsedPct ?? node.disk_used_pct ?? 0}%
                            </span>
                          </div>
                          <div className="h-1 w-full overflow-hidden rounded-full bg-obsidian">
                            <div
                              className="h-full bg-white"
                              style={{
                                width: `${live?.diskUsedPct ?? node.disk_used_pct ?? 0}%`,
                              }}
                            />
                          </div>
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-hairline pt-3 text-[11px]">
                        <div className="flex items-center gap-2">
                          <span className="text-zinc-400">
                            {node.totalFiles} files
                          </span>
                          {alerts > 0 && (
                            <span className="rounded bg-crimsonAlert/15 px-1.5 py-0.5 text-[10px] text-crimsonAlert">
                              {alerts} ALERTS
                            </span>
                          )}
                        </div>
                        <div
                          className="flex items-center gap-2"
                          onClick={(e) => e.stopPropagation()}
                        >
                          {node.status !== 'REVOKED' && (
                            <button
                              type="button"
                              onClick={() => void handleRevokeNode(node.id)}
                              className="cursor-pointer rounded border border-amber-400/40 bg-amber-400/10 px-2 py-1 text-[10px] text-amber-400 hover:bg-amber-400/20"
                            >
                              Revoke Access
                            </button>
                          )}
                          {confirmRemoveNodeId === node.id ? (
                            <button
                              type="button"
                              onClick={() => void handleRemoveNode(node.id)}
                              className="cursor-pointer rounded border border-crimsonAlert bg-crimsonAlert px-2 py-1 text-[10px] font-semibold text-white"
                            >
                              Confirm Remove
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => setConfirmRemoveNodeId(node.id)}
                              className="cursor-pointer rounded border border-crimsonAlert/40 bg-crimsonAlert/10 px-2 py-1 text-[10px] text-crimsonAlert hover:bg-crimsonAlert/20"
                            >
                              Remove
                            </button>
                          )}
                        </div>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {/* File Integrity Monitor (FIM) Table with Remove button */}
          {selectedNodeId && (
            <div className="editorial-card overflow-hidden rounded-xl">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-hairline px-5 py-4">
                <div className="font-mono text-xs font-semibold text-white">
                  FILE INTEGRITY MONITOR (FIM) //{' '}
                  {nodes.find((n) => n.id === selectedNodeId)?.label}
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="text"
                    value={fileSearch}
                    onChange={(e) => setFileSearch(e.target.value)}
                    placeholder="Filter path..."
                    className="rounded border border-hairline bg-obsidian px-2.5 py-1 font-mono text-xs text-white focus:outline-none"
                  />
                  <select
                    value={fileTypeFilter}
                    onChange={(e) =>
                      setFileTypeFilter(e.target.value as 'ALL' | MediaCategory)
                    }
                    className="rounded border border-hairline bg-obsidian px-2.5 py-1 font-mono text-xs text-white"
                  >
                    <option value="ALL">ALL MEDIA</option>
                    <option value="image">IMAGE</option>
                    <option value="text">TEXT / CODE</option>
                    <option value="audio">AUDIO</option>
                    <option value="video">VIDEO</option>
                  </select>
                  <select
                    value={fileStatusFilter}
                    onChange={(e) => setFileStatusFilter(e.target.value)}
                    className="rounded border border-hairline bg-obsidian px-2.5 py-1 font-mono text-xs text-white"
                  >
                    <option value="ALL">ALL STATUS</option>
                    <option value="VERIFIED">VERIFIED</option>
                    <option value="MODIFIED">MODIFIED</option>
                    <option value="SENSITIVE_EXPOSED">SENSITIVE_EXPOSED</option>
                  </select>
                </div>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left font-mono text-xs">
                  <thead className="border-b border-hairline text-[10px] text-zinc-500 uppercase">
                    <tr>
                      <th className="px-4 py-3">Relative Path</th>
                      <th className="px-4 py-3">Size</th>
                      <th className="px-4 py-3">SHA-256</th>
                      <th className="px-4 py-3">Status</th>
                      <th className="px-4 py-3">Risk Flag</th>
                      <th className="px-4 py-3">Logged At</th>
                      <th className="px-4 py-3">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.06]">
                    {filteredFiles.map((f) => (
                      <tr key={f.id}>
                        <td className="px-4 py-3 text-white">
                          {f.relative_path}
                        </td>
                        <td className="px-4 py-3 text-zinc-400">
                          {f.size_bytes}B
                        </td>
                        <td className="px-4 py-3 text-zinc-300">
                          <button
                            type="button"
                            onClick={() => {
                              void navigator.clipboard.writeText(f.sha256);
                              setCopiedHashId(f.id);
                              window.setTimeout(
                                () => setCopiedHashId(null),
                                1200
                              );
                            }}
                            className="cursor-pointer hover:text-white"
                            title={f.sha256}
                          >
                            {copiedHashId === f.id
                              ? '✓ Copied'
                              : `${f.sha256.slice(0, 12)}...`}
                          </button>
                        </td>
                        <td
                          className={`px-4 py-3 font-semibold ${
                            f.integrity_status === 'MODIFIED'
                              ? 'text-crimsonAlert'
                              : f.integrity_status === 'SENSITIVE_EXPOSED'
                                ? 'text-amber-400'
                                : 'text-emeraldSignal'
                          }`}
                        >
                          {f.integrity_status}
                        </td>
                        <td className="px-4 py-3 text-zinc-400">
                          {f.risk_flag || '--'}
                        </td>
                        <td
                          className="whitespace-nowrap px-4 py-3 text-[11px] text-zinc-400"
                          title={f.updated_at}
                        >
                          {formatLoggedTime(f.updated_at)}
                        </td>
                        <td className="px-4 py-3">
                          <div className="flex items-center gap-2">
                            {getMediaCategory(f.file_name) !== 'other' &&
                              f.integrity_status !== 'SENSITIVE_EXPOSED' && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    void handleViewFimFile(selectedNodeId, f)
                                  }
                                  className="cursor-pointer rounded border border-emeraldSignal/40 bg-emeraldSignal/10 px-2 py-1 text-[10px] text-emeraldSignal hover:bg-emeraldSignal/20"
                                >
                                  View
                                </button>
                              )}
                            <button
                              type="button"
                              onClick={() =>
                                void handleRemoveFimFile(selectedNodeId, f.id)
                              }
                              className="cursor-pointer rounded border border-crimsonAlert/40 bg-crimsonAlert/10 px-2 py-1 text-[10px] text-crimsonAlert hover:bg-crimsonAlert/20"
                            >
                              Remove
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 3: USER REPORTS MANAGEMENT */}
      {tab === 'reports' && (
        <div className="space-y-6">
          {/* Top Quick-Dispatch Bar */}
          <div className="editorial-card rounded-xl p-5 font-mono text-xs">
            <div className="mb-3 text-[10px] font-semibold tracking-wider text-emeraldSignal">
              QUICK DISPATCH SECURITY LOG REPORT
            </div>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
              <input
                type="email"
                value={quickEmail}
                onChange={(e) => setQuickEmail(e.target.value)}
                placeholder="recipient@company.io"
                className="rounded border border-hairline bg-obsidian px-3 py-2 text-xs text-white placeholder:text-zinc-600 focus:border-white/30 focus:outline-none"
              />
              <select
                value={quickNodeId}
                onChange={(e) => setQuickNodeId(e.target.value)}
                className="rounded border border-hairline bg-obsidian px-3 py-2 text-xs text-white"
              >
                <option value="">All Nodes</option>
                {nodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.label}
                  </option>
                ))}
              </select>
              <select
                value={quickPhase}
                onChange={(e) => setQuickPhase(e.target.value)}
                className="rounded border border-hairline bg-obsidian px-3 py-2 text-xs text-white"
              >
                {PHASE_FILTERS.map((p) => (
                  <option key={p} value={p}>
                    {p}
                  </option>
                ))}
              </select>
              <button
                type="button"
                disabled={sendingReportId === 'quick' || !quickEmail.includes('@')}
                onClick={() =>
                  void handleSendReport({
                    email: quickEmail,
                    nodeId: quickNodeId || undefined,
                    filterPhase: quickPhase,
                  })
                }
                className="cursor-pointer rounded bg-[#FAFAFA] px-4 py-2 text-xs font-semibold text-obsidian hover:bg-zinc-200 disabled:opacity-50"
              >
                {sendingReportId === 'quick'
                  ? 'Sending...'
                  : 'Send Log Report'}
              </button>
            </div>
          </div>

          {/* Live User Reports Queue & History Table */}
          <div className="editorial-card overflow-x-auto rounded-xl">
            <table className="w-full text-left font-mono text-xs">
              <thead className="border-b border-hairline text-[10px] text-zinc-500 uppercase">
                <tr>
                  <th className="px-4 py-3">Recipient Email</th>
                  <th className="px-4 py-3">Source</th>
                  <th className="px-4 py-3">Scope / Filter</th>
                  <th className="px-4 py-3">Events</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Logged / Sent At</th>
                  <th className="px-4 py-3">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {reports.length === 0 ? (
                  <tr>
                    <td
                      colSpan={7}
                      className="px-4 py-8 text-center text-zinc-500"
                    >
                      No report requests or dispatches yet.
                    </td>
                  </tr>
                ) : (
                  reports.map((r) => (
                    <tr key={r.id}>
                      <td className="px-4 py-3 text-white">
                        {r.recipient_email}
                      </td>
                      <td className="px-4 py-3 text-zinc-400">
                        {r.requested_by}
                      </td>
                      <td className="px-4 py-3 text-zinc-300">
                        {r.node_label || 'All'} · {r.filter_phase || 'ALL'}
                      </td>
                      <td className="px-4 py-3 text-zinc-300">
                        {r.event_count}
                      </td>
                      <td
                        className={`px-4 py-3 font-semibold ${
                          r.status === 'SENT'
                            ? 'text-emeraldSignal'
                            : 'text-amber-400'
                        }`}
                      >
                        {r.status}
                      </td>
                      <td
                        className="whitespace-nowrap px-4 py-3 text-[11px] text-zinc-400"
                        title={r.sent_at || r.created_at}
                      >
                        {formatLoggedTime(r.sent_at || r.created_at)}
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-2">
                          {r.status === 'PENDING' && (
                            <button
                              type="button"
                              disabled={sendingReportId === r.id}
                              onClick={() =>
                                void handleSendReport({
                                  reportId: r.id,
                                  email: r.recipient_email,
                                  nodeId: r.node_id || undefined,
                                  filterPhase: r.filter_phase,
                                })
                              }
                              className="cursor-pointer rounded border border-emeraldSignal/40 bg-emeraldSignal/15 px-2.5 py-1 text-[10px] font-semibold text-emeraldSignal hover:bg-emeraldSignal/25"
                            >
                              {sendingReportId === r.id ? 'Sending...' : 'Send'}
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => void handleRemoveReport(r.id)}
                            className="cursor-pointer rounded border border-crimsonAlert/40 bg-crimsonAlert/10 px-2 py-1 text-[10px] text-crimsonAlert hover:bg-crimsonAlert/20"
                          >
                            Remove
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 4: ACTIVE QUARANTINES */}
      {tab === 'quarantine' && (
        <div className="editorial-card overflow-x-auto rounded-xl">
          <table className="w-full text-left font-mono text-xs">
            <thead className="border-b border-hairline text-[10px] text-zinc-500 uppercase">
              <tr>
                <th className="px-4 py-3">Client IP</th>
                <th className="px-4 py-3">Blocked Until</th>
                <th className="px-4 py-3">Remaining TTL</th>
                <th className="px-4 py-3">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {quarantines.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-4 py-6 text-center text-zinc-500">
                    No active IP quarantines.
                  </td>
                </tr>
              ) : (
                quarantines.map((q) => (
                  <tr key={q.ip}>
                    <td className="px-4 py-3 text-crimsonAlert">{q.ip}</td>
                    <td className="px-4 py-3 text-zinc-400">{q.blockedUntil}</td>
                    <td className="px-4 py-3 text-zinc-200">
                      {q.remainingSec ?? q.remainingSeconds ?? 0}s
                    </td>
                    <td className="px-4 py-3">
                      <button
                        type="button"
                        onClick={() => void handleReleaseIp(q.ip)}
                        className="cursor-pointer rounded border border-emeraldSignal/40 bg-emeraldSignal/10 px-2.5 py-1 text-[11px] text-emeraldSignal hover:bg-emeraldSignal/20"
                      >
                        Release IP
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* TAB 5: AUDIT REQUESTS */}
      {tab === 'audits' && (
        <div className="editorial-card overflow-x-auto rounded-xl">
          <table className="w-full text-left font-mono text-xs">
            <thead className="border-b border-hairline text-[10px] text-zinc-500 uppercase">
              <tr>
                <th className="px-4 py-3">Reference</th>
                <th className="px-4 py-3">Organization</th>
                <th className="px-4 py-3">Contact</th>
                <th className="px-4 py-3">Logged At</th>
                <th className="px-4 py-3">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {audits.map((a) => (
                <tr key={a.id}>
                  <td className="px-4 py-3 text-emeraldSignal">
                    {a.reference_id}
                  </td>
                  <td className="px-4 py-3 text-white">{a.organization}</td>
                  <td className="px-4 py-3 text-zinc-400">
                    {a.full_name} ({a.email})
                  </td>
                  <td
                    className="whitespace-nowrap px-4 py-3 text-[11px] text-zinc-400"
                    title={a.created_at}
                  >
                    {formatLoggedTime(a.created_at)}
                  </td>
                  <td className="px-4 py-3">
                    <select
                      value={a.status || 'NEW'}
                      onChange={(e) =>
                        void handleAuditStatusChange(a.id, e.target.value)
                      }
                      className="rounded border border-hairline bg-obsidian px-2 py-1 text-xs text-white"
                    >
                      <option value="NEW">NEW</option>
                      <option value="SCHEDULED">SCHEDULED</option>
                      <option value="COMPLETED">COMPLETED</option>
                    </select>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Enroll Client Node Modal */}
      {enrollOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
          onClick={() => setEnrollOpen(false)}
        >
          <div
            className="w-full max-w-2xl rounded-xl border border-hairline bg-carbon p-6 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-4 flex items-center justify-between border-b border-hairline pb-3">
              <div>
                <h3 className="font-display text-lg font-bold text-white">
                  Enroll Client Endpoint Node
                </h3>
                <p className="font-mono text-[11px] text-zinc-500">
                  ONE-TIME ENROLLMENT KEY + STANDALONE .EXE OR CLI
                </p>
              </div>
              <button
                type="button"
                onClick={() => setEnrollOpen(false)}
                className="cursor-pointer font-mono text-xs text-zinc-400 hover:text-white"
              >
                CLOSE
              </button>
            </div>

            {!enrollResult ? (
              <form
                onSubmit={(e) => void handleEnrollNode(e)}
                className="space-y-4"
              >
                <div className="input-shell rounded-md border border-hairline bg-obsidian px-3 py-2">
                  <label
                    htmlFor="node-label-input"
                    className="mb-1 block font-mono text-[10px] text-zinc-500"
                  >
                    CLIENT / MACHINE LABEL
                  </label>
                  <input
                    id="node-label-input"
                    type="text"
                    required
                    value={enrollLabel}
                    onChange={(e) => setEnrollLabel(e.target.value)}
                    className="w-full bg-transparent font-mono text-sm text-white focus:outline-none"
                  />
                  <div className="input-beam" />
                </div>
                <button
                  type="submit"
                  className="w-full cursor-pointer rounded-md bg-[#FAFAFA] py-2.5 font-mono text-xs font-semibold text-obsidian hover:bg-zinc-200"
                >
                  Generate Enrollment Key
                </button>
              </form>
            ) : (
              <div className="space-y-5 font-mono text-xs">
                <div className="flex items-center justify-between rounded-lg border border-emeraldSignal/35 bg-obsidian p-4">
                  <div>
                    <div className="text-[10px] text-zinc-500">
                      ONE-TIME ENROLLMENT KEY:
                    </div>
                    <div className="mt-1 text-base font-bold text-emeraldSignal">
                      {enrollResult.enrollmentKey}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      void navigator.clipboard.writeText(
                        enrollResult.enrollmentKey
                      );
                      setCopiedKey(true);
                      window.setTimeout(() => setCopiedKey(false), 1500);
                    }}
                    className="cursor-pointer rounded border border-hairline bg-carbon px-3 py-1.5 text-white"
                  >
                    {copiedKey ? '✓ Copied' : 'Copy Key'}
                  </button>
                </div>

                <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                  <div className="space-y-3 rounded-lg border border-hairline bg-obsidian p-4">
                    <div className="text-[10px] font-semibold text-white">
                      OPTION 1 — WINDOWS DESKTOP AGENT (.EXE)
                    </div>
                    {releaseInfo?.available ? (
                      <>
                        <a
                          href={
                            releaseInfo.downloadUrl || enrollResult.downloadUrl
                          }
                          download="cyber-enc-dec-agent.exe"
                          className="inline-flex w-full items-center justify-center rounded bg-[#FAFAFA] px-3 py-2 text-[11px] font-semibold text-obsidian hover:bg-zinc-200"
                        >
                          Download cyber-enc-dec-agent.exe (
                          {releaseInfo.sizeBytes
                            ? `${(releaseInfo.sizeBytes / 1024 / 1024).toFixed(1)} MB`
                            : 'win-x64'}
                          )
                        </a>
                        {releaseInfo.sha256 && (
                          <div className="truncate text-[10px] text-zinc-500">
                            SHA256: {releaseInfo.sha256}
                          </div>
                        )}
                      </>
                    ) : (
                      <div className="rounded border border-hairline bg-carbon p-2 text-[10px] text-zinc-400">
                        {releaseInfo?.buildHint ||
                          'Run npm run agent:build-exe'}
                      </div>
                    )}
                    <div className="rounded border border-hairline bg-carbon p-2 text-[10px] break-all text-zinc-300">
                      {enrollResult.exeCommand}
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        void navigator.clipboard.writeText(
                          enrollResult.exeCommand
                        );
                        setCopiedCmd('exe');
                        window.setTimeout(() => setCopiedCmd(null), 1500);
                      }}
                      className="w-full cursor-pointer rounded border border-hairline bg-carbon py-1.5 text-[10px] text-zinc-200"
                    >
                      {copiedCmd === 'exe' ? '✓ Copied' : 'Copy .exe Command'}
                    </button>
                    <p className="text-[10px] text-zinc-500">
                      Or simply double-click the .exe and paste the Enrollment
                      Key when prompted.
                    </p>
                  </div>

                  <div className="flex flex-col justify-between space-y-3 rounded-lg border border-hairline bg-obsidian p-4">
                    <div className="space-y-3">
                      <div className="text-[10px] font-semibold text-white">
                        OPTION 2 — TERMINAL CLI INSTALLER
                      </div>
                      <div className="rounded border border-hairline bg-carbon p-2.5 text-[10px] break-all text-zinc-300">
                        {enrollResult.cliCommand}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        void navigator.clipboard.writeText(
                          enrollResult.cliCommand
                        );
                        setCopiedCmd('cli');
                        window.setTimeout(() => setCopiedCmd(null), 1500);
                      }}
                      className="w-full cursor-pointer rounded border border-hairline bg-carbon py-2 text-[10px] text-zinc-200"
                    >
                      {copiedCmd === 'cli' ? '✓ Copied' : 'Copy CLI Command'}
                    </button>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
      {/* FIM Media & Text Preview Modal */}
      {previewState && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/85 p-4 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
          onClick={closePreview}
        >
          <div
            className="w-full max-w-3xl rounded-xl border border-hairline bg-carbon p-5 shadow-2xl sm:p-6"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-4 flex items-start justify-between gap-4 border-b border-hairline pb-3">
              <div className="min-w-0 font-mono">
                <div className="text-[10px] tracking-widest text-emeraldSignal uppercase">
                  FIM MEDIA &amp; TEXT VIEWER // {previewState.category}
                </div>
                <h3 className="mt-1 truncate text-sm font-bold text-white">
                  {previewState.file.relative_path}
                </h3>
                <div className="mt-1 truncate text-[10px] text-zinc-500">
                  {previewState.file.size_bytes}B · SHA256:{' '}
                  {previewState.file.sha256}
                </div>
              </div>
              <button
                type="button"
                onClick={closePreview}
                className="shrink-0 cursor-pointer rounded border border-hairline bg-obsidian px-3 py-1 font-mono text-xs text-zinc-300 hover:text-white"
              >
                CLOSE
              </button>
            </div>

            {previewState.loading ? (
              <div className="py-12 text-center font-mono text-xs text-zinc-400">
                Decrypting &amp; streaming preview...
              </div>
            ) : previewState.error ? (
              <div className="rounded-lg border border-crimsonAlert/40 bg-crimsonAlert/10 p-4 font-mono text-xs text-crimsonAlert">
                {previewState.error}
              </div>
            ) : previewState.category === 'image' && previewState.objectUrl ? (
              <div className="flex justify-center rounded-lg border border-hairline bg-obsidian p-3">
                <img
                  src={previewState.objectUrl}
                  alt={previewState.file.file_name}
                  className="max-h-[65vh] rounded object-contain"
                />
              </div>
            ) : previewState.category === 'video' && previewState.objectUrl ? (
              <video
                src={previewState.objectUrl}
                controls
                autoPlay
                className="max-h-[65vh] w-full rounded-lg border border-hairline bg-black"
              />
            ) : previewState.category === 'audio' && previewState.objectUrl ? (
              <div className="rounded-lg border border-hairline bg-obsidian p-6">
                <audio
                  src={previewState.objectUrl}
                  controls
                  autoPlay
                  className="w-full"
                />
              </div>
            ) : previewState.category === 'text' ? (
              <pre className="max-h-[65vh] overflow-auto rounded-lg border border-hairline bg-obsidian p-4 font-mono text-xs leading-relaxed whitespace-pre-wrap text-zinc-200">
                {previewState.textContent}
              </pre>
            ) : null}
          </div>
        </div>
      )}
    </main>
  );
}
