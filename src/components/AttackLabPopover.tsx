import { useState } from 'react';

export type AttackVectorType = 'SQLI' | 'XSS' | 'RATE_BURST' | 'REVOKED_JWT';

export interface AttackPacketReadout {
  httpStatus: number;
  status: string;
  vector: string;
  riskScore: number;
  breakdown: string[];
  blockedUntil?: string | null;
}

interface AttackLabPopoverProps {
  isOpen: boolean;
  onClose: () => void;
  onTriggerAttack: (vector: AttackVectorType) => Promise<AttackPacketReadout>;
  onReleaseQuarantine: () => Promise<void>;
  simulateThreat: boolean;
}

const ATTACK_TRIGGERS: {
  id: AttackVectorType;
  testId: string;
  label: string;
  desc: string;
}[] = [
  {
    id: 'SQLI',
    testId: 'attack-sqli',
    label: '1. SQL Injection',
    desc: 'Fires UNION SELECT payload -> 403 ISOLATED',
  },
  {
    id: 'XSS',
    testId: 'attack-xss',
    label: '2. XSS Script Injection',
    desc: 'Fires <script> payload -> 403 ISOLATED',
  },
  {
    id: 'RATE_BURST',
    testId: 'attack-burst',
    label: '3. Rate Burst Flood',
    desc: 'Fires rapid request flood -> +70 / +100 rate limit',
  },
  {
    id: 'REVOKED_JWT',
    testId: 'attack-jwt',
    label: '4. Revoked JWT Replay',
    desc: 'Replays revoked Bearer token -> 401 REVOKED',
  },
];

export function AttackLabPopover({
  isOpen,
  onClose,
  onTriggerAttack,
  onReleaseQuarantine,
  simulateThreat,
}: AttackLabPopoverProps) {
  const [running, setRunning] = useState<AttackVectorType | null>(null);
  const [readout, setReadout] = useState<AttackPacketReadout | null>(null);

  if (!isOpen) return null;

  const handleRun = async (vector: AttackVectorType) => {
    setRunning(vector);
    const result = await onTriggerAttack(vector);
    setReadout(result);
    setRunning(null);
  };

  const handleReset = async () => {
    await onReleaseQuarantine();
    setReadout(null);
  };

  return (
    <div className="fixed top-18 right-4 z-50 w-[340px] rounded-xl border border-hairline bg-carbon/95 p-4 shadow-2xl backdrop-blur-xl sm:right-6 sm:w-[380px]">
      <div className="mb-3 flex items-center justify-between border-b border-hairline pb-2.5">
        <div className="flex items-center gap-2">
          <span
            className={`h-2 w-2 rounded-full ${
              simulateThreat ? 'threat-pulse bg-crimsonAlert' : 'bg-emeraldSignal'
            }`}
          />
          <span className="font-mono text-[11px] font-semibold tracking-wider text-white">
            MULTI-VECTOR ATTACK LAB
          </span>
        </div>
        <div className="flex items-center gap-2.5">
          <button
            type="button"
            role="switch"
            aria-checked={simulateThreat}
            aria-label="Toggle Threat Simulation"
            disabled={running !== null}
            onClick={() => {
              if (simulateThreat) {
                void handleReset();
              } else {
                void handleRun('SQLI');
              }
            }}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-hairline bg-obsidian px-2 py-1 font-mono text-[10px] text-zinc-300 transition-colors hover:border-white/25 disabled:opacity-60"
          >
            <span>{simulateThreat ? 'ON' : 'OFF'}</span>
            <span
              className={`flex h-3.5 w-6 items-center rounded-full p-0.5 transition-colors duration-200 ${
                simulateThreat ? 'bg-crimsonAlert' : 'bg-zinc-700'
              }`}
            >
              <span
                className={`h-2.5 w-2.5 transform rounded-full bg-white transition-transform duration-200 ${
                  simulateThreat ? 'translate-x-2.5' : 'translate-x-0'
                }`}
              />
            </span>
          </button>
          <button
            type="button"
            onClick={onClose}
            className="cursor-pointer font-mono text-[10px] text-zinc-400 hover:text-white"
          >
            CLOSE
          </button>
        </div>
      </div>

      <div className="space-y-2">
        {ATTACK_TRIGGERS.map((item) => (
          <button
            key={item.id}
            type="button"
            data-testid={item.testId}
            disabled={running !== null}
            onClick={() => void handleRun(item.id)}
            className="flex w-full cursor-pointer items-center justify-between rounded-lg border border-hairline bg-obsidian px-3 py-2 text-left transition-colors hover:border-crimsonAlert/45 disabled:opacity-60"
          >
            <div>
              <div className="font-mono text-xs font-medium text-white">
                {item.label}
              </div>
              <div className="font-mono text-[10px] text-zinc-500">
                {item.desc}
              </div>
            </div>
            <span className="shrink-0 whitespace-nowrap font-mono text-[10px] text-crimsonAlert">
              {running === item.id ? 'FIRING...' : 'FIRE →'}
            </span>
          </button>
        ))}
      </div>

      {readout && (
        <div className="mt-3 space-y-1.5 rounded-lg border border-crimsonAlert/35 bg-obsidian p-3 font-mono text-[10px]">
          <div className="flex items-center justify-between">
            <span className="text-zinc-500">HTTP_STATUS:</span>
            <span className="font-semibold text-crimsonAlert">
              {readout.httpStatus} {readout.status}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-zinc-500">VECTOR_MATCHED:</span>
            <span className="text-white">{readout.vector}</span>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-zinc-500">RISK_SCORE:</span>
            <span className="text-crimsonAlert">{readout.riskScore}</span>
          </div>
          {readout.breakdown.length > 0 && (
            <div className="border-t border-hairline pt-1.5 text-zinc-400">
              {readout.breakdown.join(' | ')}
            </div>
          )}
        </div>
      )}

      <div className="mt-3 flex items-center justify-between gap-2 border-t border-hairline pt-3">
        <span className="font-mono text-[10px] text-zinc-500">
          {simulateThreat ? 'IP QUARANTINED' : 'GATEWAY NOMINAL'}
        </span>
        <button
          type="button"
          data-testid="release-quarantine"
          onClick={() => void handleReset()}
          className="cursor-pointer rounded-md border border-emeraldSignal/40 bg-emeraldSignal/10 px-3 py-1.5 font-mono text-[11px] font-medium text-emeraldSignal transition-colors hover:bg-emeraldSignal/20"
        >
          Release Quarantine
        </button>
      </div>
    </div>
  );
}
