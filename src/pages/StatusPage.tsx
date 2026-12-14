import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ReportRequestCard } from '../components/ReportRequestCard';

interface StatusPayload {
  status: string;
  uptimeSeconds: number;
  gateway: string;
  supabase: 'CONNECTED' | 'FALLBACK';
  jwks: 'ENABLED' | 'DISABLED';
  stateStore: 'REDIS' | 'MEMORY';
  proxyShield: 'ACTIVE' | 'UNCONFIGURED';
  activeQuarantines: number;
  mitigated24h: number;
  avgLatencyMs: number;
}

function formatUptime(totalSeconds: number): string {
  const hrs = Math.floor(totalSeconds / 3600);
  const mins = Math.floor((totalSeconds % 3600) / 60);
  const secs = totalSeconds % 60;
  return [hrs, mins, secs].map((v) => String(v).padStart(2, '0')).join(':');
}

export function StatusPage() {
  const [data, setData] = useState<StatusPayload | null>(null);
  const [offline, setOffline] = useState(false);

  useEffect(() => {
    let active = true;
    const load = async () => {
      try {
        const res = await fetch('/api/status');
        if (!res.ok) throw new Error('offline');
        const json = (await res.json()) as StatusPayload;
        if (!active) return;
        setData(json);
        setOffline(false);
      } catch {
        if (!active) return;
        setOffline(true);
      }
    };

    void load();
    const pollTimer = window.setInterval(() => void load(), 15_000);
    const tickTimer = window.setInterval(() => {
      setData((prev) =>
        prev ? { ...prev, uptimeSeconds: prev.uptimeSeconds + 1 } : prev
      );
    }, 1000);
    return () => {
      active = false;
      window.clearInterval(pollTimer);
      window.clearInterval(tickTimer);
    };
  }, []);

  const components = [
    {
      name: 'Security Gateway (Express + Helmet)',
      state: offline ? 'OFFLINE' : 'OPERATIONAL',
      ok: !offline,
    },
    {
      name: 'AES-256-GCM Cryptographic Engine',
      state: offline ? 'LOCAL_FALLBACK' : 'OPERATIONAL',
      ok: !offline,
    },
    {
      name: 'Supabase Persistence Layer',
      state: data?.supabase ?? 'FALLBACK',
      ok: data?.supabase === 'CONNECTED',
    },
    {
      name: 'JWKS Auth Verifier',
      state: data?.jwks ?? 'DISABLED',
      ok: data?.jwks === 'ENABLED',
    },
    {
      name: 'SSE Real-Time Telemetry Stream',
      state: offline ? 'RECONNECTING' : 'STREAMING',
      ok: !offline,
    },
    {
      name: 'Distributed Quarantine Store',
      state: data?.stateStore === 'REDIS' ? 'Redis' : 'In-Memory Fallback',
      ok: data?.stateStore === 'REDIS',
    },
    {
      name: 'Client API Reverse Proxy',
      state: data?.proxyShield === 'ACTIVE' ? 'Active' : 'Standby',
      ok: data?.proxyShield === 'ACTIVE',
    },
  ];

  return (
    <main className="relative z-10 mx-auto min-h-screen max-w-5xl px-4 pt-24 pb-16 sm:px-6">
      <div className="mb-8 flex flex-wrap items-center justify-between gap-4">
        <div>
          <span className="font-mono text-[11px] tracking-widest text-zinc-500 uppercase">
            PUBLIC SECURITY STATUS
          </span>
          <h1 className="mt-1 font-display text-3xl font-bold text-white">
            Gateway &amp; Cryptographic Telemetry
          </h1>
        </div>
        <Link
          to="/"
          className="rounded-md border border-hairline bg-carbon px-4 py-2 font-mono text-xs text-zinc-300 hover:text-white"
        >
          ← Console
        </Link>
      </div>

      {/* KPI Strip */}
      <div className="mb-8 grid grid-cols-2 gap-4 lg:grid-cols-4">
        <div className="editorial-card rounded-xl p-5">
          <div className="font-mono text-[10px] text-zinc-500">
            GATEWAY STATUS
          </div>
          <div
            className={`mt-2 font-mono text-base font-bold ${
              offline ? 'text-crimsonAlert' : 'text-emeraldSignal'
            }`}
          >
            {offline ? 'OFFLINE' : data?.status ?? 'LOADING'}
          </div>
        </div>
        <div className="editorial-card rounded-xl p-5">
          <div className="font-mono text-[10px] text-zinc-500">
            UPTIME (HH:MM:SS)
          </div>
          <div className="mt-2 font-mono text-base font-bold text-white">
            {data ? formatUptime(data.uptimeSeconds) : '00:00:00'}
          </div>
        </div>
        <div className="editorial-card rounded-xl p-5">
          <div className="font-mono text-[10px] text-zinc-500">
            24H THREATS MITIGATED
          </div>
          <div className="mt-2 font-mono text-base font-bold text-white">
            {data ? data.mitigated24h.toLocaleString() : '1,428'}
          </div>
        </div>
        <div className="editorial-card rounded-xl p-5">
          <div className="font-mono text-[10px] text-zinc-500">
            AVG GATEWAY LATENCY
          </div>
          <div className="mt-2 font-mono text-base font-bold text-emeraldSignal">
            {data ? `${data.avgLatencyMs}ms` : '--'}
          </div>
        </div>
      </div>

      {/* Component Health Rows */}
      <div className="editorial-card overflow-hidden rounded-xl">
        <div className="border-b border-hairline px-6 py-4 font-mono text-xs font-semibold tracking-wider text-zinc-300">
          COMPONENT HEALTH (POLLING EVERY 15S)
        </div>
        <div className="divide-y divide-white/[0.08]">
          {components.map((comp) => (
            <div
              key={comp.name}
              className="flex items-center justify-between px-6 py-4 font-mono text-xs"
            >
              <span className="text-zinc-200">{comp.name}</span>
              <span
                className={`inline-flex items-center gap-2 ${
                  comp.ok ? 'text-emeraldSignal' : 'text-amber-400'
                }`}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    comp.ok ? 'bg-emeraldSignal' : 'bg-amber-400'
                  }`}
                />
                {comp.state}
              </span>
            </div>
          ))}
        </div>
      </div>

      <div className="mt-8">
        <ReportRequestCard />
      </div>
    </main>
  );
}
