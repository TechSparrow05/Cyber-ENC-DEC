interface StageIndicatorProps {
  activeIdx: number;
  simulateThreat: boolean;
  onSelectTarget: (selector: string) => void;
}

const RAIL_ITEMS = [
  { idx: 0, code: '00', target: '#sec-hero', title: '00 Hero' },
  { idx: 1, code: '01', target: '#sec-stage-1', title: '01 Surface Monitoring' },
  { idx: 2, code: '02', target: '#sec-stage-2', title: '02 Threat Detection' },
  { idx: 3, code: '03', target: '#sec-stage-3', title: '03 Autonomous Isolation' },
  { idx: 4, code: '04', target: '#sec-stage-4', title: '04 Exploded Teardown' },
  { idx: 5, code: '05', target: '#sec-sandbox', title: '05 Live Sandbox' },
];

export function StageIndicator({
  activeIdx,
  simulateThreat,
  onSelectTarget,
}: StageIndicatorProps) {
  const isAlert = simulateThreat || activeIdx === 2;

  return (
    <aside
      aria-label="Scroll Stage Navigation"
      className="fixed top-1/2 right-6 z-40 hidden -translate-y-1/2 flex-col items-end gap-3.5 rounded-full border border-hairline bg-carbon/75 px-2.5 py-3.5 backdrop-blur-md xl:flex"
    >
      <div className="pointer-events-none absolute top-5 right-[13px] bottom-5 w-px bg-white/10" />
      {RAIL_ITEMS.map((item) => {
        const isActive = activeIdx === item.idx;
        const dotActive = isAlert
          ? 'bg-crimsonAlert ring-4 ring-crimsonAlert/25'
          : 'bg-emeraldSignal ring-4 ring-emeraldSignal/20';

        return (
          <button
            key={item.idx}
            type="button"
            onClick={() => onSelectTarget(item.target)}
            title={item.title}
            aria-label={`Jump to ${item.title}`}
            aria-current={isActive ? 'step' : undefined}
            className={`relative z-10 flex cursor-pointer items-center gap-2 font-mono text-[10px] transition-colors ${
              isActive
                ? 'font-semibold text-white'
                : 'text-zinc-500 hover:text-white'
            }`}
          >
            <span>{item.code}</span>
            <span
              className={`rounded-full transition-all ${
                isActive
                  ? `h-2 w-2 ${dotActive}`
                  : 'h-1.5 w-1.5 bg-zinc-600'
              }`}
            />
          </button>
        );
      })}
    </aside>
  );
}
