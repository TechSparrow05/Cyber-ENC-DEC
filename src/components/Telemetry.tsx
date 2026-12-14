import { useEffect, useState } from 'react';
import type {
  BackendTelemetryEvent,
  GatewayStatus,
} from '../hooks/useSecurityTelemetry';
import { handleSpotlightMove } from '../utils/effects';

interface TelemetryProps {
  simulateThreat: boolean;
  gatewayStatus: GatewayStatus;
  mitigatedCount: number;
  events: BackendTelemetryEvent[];
}

export function Telemetry({
  simulateThreat,
  gatewayStatus,
  mitigatedCount,
  events,
}: TelemetryProps) {
  const [sparkPoints, setSparkPoints] = useState<number[]>([
    32, 28, 30, 22, 25, 15, 18, 10,
  ]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      setSparkPoints((prev) => {
        const next = prev.slice(1);
        next.push(
          simulateThreat
            ? Math.floor(Math.random() * 22) + 4
            : Math.floor(Math.random() * 12) + 18
        );
        return next;
      });
    }, 1600);

    return () => window.clearInterval(timer);
  }, [simulateThreat]);

  const pointsAttr = sparkPoints.map((y, i) => `${i * 11.4},${y}`).join(' ');
  const latestEvent = events[events.length - 1];

  return (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
      <div
        onMouseMove={handleSpotlightMove}
        className="editorial-card flex items-center justify-between gap-4 rounded-xl p-5"
      >
        <div className="relative z-10 space-y-1.5 font-mono text-xs">
          <div className="flex items-center gap-2">
            <span
              className={`h-2 w-2 rounded-full ${
                simulateThreat
                  ? 'threat-pulse bg-crimsonAlert'
                  : 'bg-emeraldSignal'
              }`}
            />
            <span
              className={`font-semibold ${
                simulateThreat ? 'text-crimsonAlert' : 'text-emeraldSignal'
              }`}
            >
              {simulateThreat ? '3 ACTIVE INTRUSIONS' : '0 ACTIVE THREATS'}
            </span>
          </div>
          <div className="text-zinc-400">
            INTEGRITY:{' '}
            <span className="text-white">
              {simulateThreat ? '99.4%' : '100.0%'}
            </span>
          </div>
          <div className="text-zinc-400">
            MITIGATED:{' '}
            <span className="text-white">{mitigatedCount.toLocaleString()}</span>
          </div>
        </div>

        <svg
          viewBox="0 0 80 38"
          className="relative z-10 h-11 w-20 shrink-0 overflow-visible"
        >
          <polyline
            fill="none"
            stroke={simulateThreat ? '#EF4444' : '#A1A1AA'}
            strokeWidth="1.5"
            strokeLinecap="round"
            strokeLinejoin="round"
            points={pointsAttr}
          />
        </svg>
      </div>

      <div
        onMouseMove={handleSpotlightMove}
        className="editorial-card flex flex-col justify-center space-y-1.5 rounded-xl p-5 font-mono text-[11px]"
      >
        <div className="relative z-10 flex items-center justify-between text-[10px] tracking-widest text-zinc-500">
          <span>SSE TELEMETRY BUS</span>
          <span
            className={
              gatewayStatus === 'GATEWAY: ONLINE'
                ? 'text-emeraldSignal'
                : 'text-zinc-400'
            }
          >
            {gatewayStatus}
          </span>
        </div>
        <div className="relative z-10 truncate text-[11px] text-zinc-300">
          {latestEvent
            ? `[${latestEvent.level}] ${latestEvent.detail}`
            : 'Awaiting telemetry stream...'}
        </div>
        <div className="relative z-10 flex items-center gap-1.5 pt-1">
          {[0, 1, 2, 3, 4].map((i) => (
            <span
              key={i}
              className={`h-1 flex-1 rounded-full ${
                simulateThreat ? 'bg-crimsonAlert' : 'bg-emeraldSignal'
              }`}
            />
          ))}
        </div>
      </div>
    </div>
  );
}
