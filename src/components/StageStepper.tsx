import { handleSpotlightMove } from '../utils/effects';

interface StageStepperProps {
  activeStage: number;
  simulateThreat: boolean;
  onSelectStage: (stageNum: number) => void;
}

const STEPS = [
  {
    num: '01',
    label: 'SURFACE MONITORING',
    note: '[STAGE 01] Continuous telemetry sweep active across 48 edge PoPs and API gateways.',
  },
  {
    num: '02',
    label: 'THREAT DETECTION',
    note: '[STAGE 02] Behavioral anomaly engines scanning payload entropy and token drift in real time.',
  },
  {
    num: '03',
    label: 'AUTONOMOUS ISOLATION',
    note: '[STAGE 03] Micro-segmentation plates engaged. Suspicious lateral packets quarantined in <4ms.',
  },
  {
    num: '04',
    label: 'END-TO-END ENCRYPTION',
    note: '[STAGE 04] AES-256-GCM + ML-KEM hybrid key rotation active across all workload channels.',
  },
  {
    num: '05',
    label: 'AUTONOMOUS MITIGATION',
    note: '[STAGE 05] Global edge policy synchronized. Repeat intrusion vectors permanently null-routed.',
  },
];

export function StageStepper({
  activeStage,
  simulateThreat,
  onSelectStage,
}: StageStepperProps) {
  const isAlert = simulateThreat || activeStage === 2;
  const activeMeta = STEPS[activeStage - 1] ?? STEPS[2];

  return (
    <div
      onMouseMove={handleSpotlightMove}
      className="gsap-box spotlight-box corner-ticks flex flex-col justify-between p-6 sm:p-8"
    >
      <span className="tick tick-tl" />
      <span className="tick tick-tr" />
      <span className="tick tick-bl" />
      <span className="tick tick-br" />

      <div className="relative z-10">
        <div className="mb-5 flex items-center justify-between">
          <h2
            className="scramble-text font-mono text-xs font-semibold tracking-widest text-zinc-200 uppercase"
            data-text="5-STAGE DEFENSE ARCHITECTURE"
          >
            5-STAGE DEFENSE ARCHITECTURE
          </h2>
          <span className="font-mono text-[10px] text-zinc-500">SYNCED</span>
        </div>

        <div className="relative space-y-3 pl-4">
          <div className="absolute top-2.5 bottom-2.5 left-[19px] w-px bg-white/10" />

          {STEPS.map((step, idx) => {
            const stageNum = idx + 1;
            const isActive = activeStage === stageNum;
            const dotClass = isActive
              ? isAlert
                ? 'bg-crimsonAlert ring-4 ring-crimsonAlert/25'
                : 'bg-emeraldSignal ring-4 ring-emeraldSignal/20'
              : 'bg-zinc-600 group-hover:bg-zinc-300';

            return (
              <button
                key={step.num}
                type="button"
                onClick={() => onSelectStage(stageNum)}
                className="group flex w-full cursor-pointer items-center gap-3.5 py-1 text-left focus:outline-none"
              >
                <span
                  className={`relative z-10 h-2 w-2 rounded-full transition-all ${dotClass}`}
                />
                <span
                  className={`font-mono text-xs tracking-wider transition-colors ${
                    isActive
                      ? 'font-semibold text-white'
                      : 'text-zinc-500 group-hover:text-zinc-200'
                  }`}
                >
                  {step.num} &nbsp;{step.label}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      <div className="relative z-10 mt-5 border-t border-hairline pt-3">
        <p className="font-mono text-[11px] leading-relaxed text-zinc-400">
          {activeMeta.note}
        </p>
      </div>
    </div>
  );
}
