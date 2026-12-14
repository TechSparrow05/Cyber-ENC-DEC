import { useCallback, useEffect, useState } from 'react';

export type TelemetryLevel = 'SECURE' | 'WARN' | 'ISOLATED';

export interface BackendTelemetryEvent {
  id: string;
  timestamp: string;
  level: TelemetryLevel;
  stage: string;
  ip: string;
  detail: string;
  riskScore: number;
}

export type GatewayStatus = 'GATEWAY: ONLINE' | 'LOCAL FALLBACK';

export function useSecurityTelemetry() {
  const [gatewayStatus, setGatewayStatus] =
    useState<GatewayStatus>('LOCAL FALLBACK');
  const [events, setEvents] = useState<BackendTelemetryEvent[]>([]);
  const [mitigatedCount, setMitigatedCount] = useState(1428);
  const [backendIsolated, setBackendIsolated] = useState(false);

  const pushLocalEvent = useCallback(
    (level: TelemetryLevel, stage: string, detail: string, riskScore = 0) => {
      const evt: BackendTelemetryEvent = {
        id: Math.random().toString(16).slice(2, 10),
        timestamp: new Date().toISOString(),
        level,
        stage,
        ip: '127.0.0.1',
        detail,
        riskScore,
      };
      setEvents((prev) => [...prev.slice(-19), evt]);
    },
    []
  );

  useEffect(() => {
    let source: EventSource | null = null;
    let closed = false;

    const connect = () => {
      if (closed) return;
      source = new EventSource('/api/telemetry/stream');

      source.onopen = () => {
        setGatewayStatus('GATEWAY: ONLINE');
      };

      source.onmessage = (msg) => {
        setGatewayStatus('GATEWAY: ONLINE');
        try {
          const parsed = JSON.parse(msg.data) as BackendTelemetryEvent;
          setEvents((prev) => [...prev.slice(-19), parsed]);

          if (parsed.level === 'ISOLATED') {
            setBackendIsolated(true);
            setMitigatedCount((prev) => prev + 1);
          } else if (
            parsed.level === 'SECURE' &&
            parsed.stage === 'STAGE_05_RECOVERY'
          ) {
            setBackendIsolated(false);
          }
        } catch {
          // Ignore malformed SSE frames
        }
      };

      source.onerror = () => {
        setGatewayStatus('LOCAL FALLBACK');
      };
    };

    connect();

    return () => {
      closed = true;
      source?.close();
    };
  }, []);

  return {
    gatewayStatus,
    events,
    mitigatedCount,
    backendIsolated,
    setBackendIsolated,
    pushLocalEvent,
  };
}
