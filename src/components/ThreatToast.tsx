import { useState } from 'react';
import type { BackendTelemetryEvent } from '../hooks/useSecurityTelemetry';

interface ThreatToastProps {
  events: BackendTelemetryEvent[];
}

export function ThreatToast({ events }: ThreatToastProps) {
  const [collapsed, setCollapsed] = useState(false);
  const recent = events.slice(-10);

  return (
    <div
      id="threat-toast"
      className="fixed right-6 bottom-5 z-50 w-80 overflow-hidden rounded-lg border border-crimsonAlert/40 bg-carbon/92 shadow-2xl backdrop-blur-xl sm:w-96"
    >
      <div className="flex items-center justify-between border-b border-crimsonAlert/25 bg-crimsonAlert/10 px-3.5 py-2">
        <div className="flex items-center gap-2 font-mono text-[10px] font-semibold tracking-wider text-crimsonAlert">
          <span className="threat-pulse h-2 w-2 rounded-full bg-crimsonAlert" />
          <span>LIVE_INTRUSION_STREAM // LOCKDOWN</span>
        </div>
        <button
          type="button"
          onClick={() => setCollapsed((prev) => !prev)}
          className="cursor-pointer font-mono text-[10px] text-zinc-400 hover:text-white"
        >
          {collapsed ? 'SHOW' : 'HIDE'}
        </button>
      </div>

      {!collapsed && (
        <div className="h-32 space-y-1.5 overflow-y-auto p-3 font-mono text-[10px] text-zinc-300">
          {recent.length === 0 ? (
            <div className="text-zinc-500">
              Listening for Security Gateway events...
            </div>
          ) : (
            recent.map((item) => {
              const t = item.timestamp.split('T')[1]?.slice(0, 8) ?? '--:--:--';
              const tagColor =
                item.level === 'ISOLATED'
                  ? 'text-crimsonAlert'
                  : item.level === 'WARN'
                    ? 'text-amber-400'
                    : 'text-emeraldSignal';
              return (
                <div key={item.id}>
                  <span className="text-zinc-500">[{t}]</span>{' '}
                  <span className={`font-semibold ${tagColor}`}>
                    [{item.level}]
                  </span>{' '}
                  {item.detail}
                </div>
              );
            })
          )}
        </div>
      )}
    </div>
  );
}
