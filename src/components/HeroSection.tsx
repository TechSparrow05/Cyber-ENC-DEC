interface HeroSectionProps {
  onOpenAudit: () => void;
  simulateThreat: boolean;
  onNavigate: (selector: string) => void;
}

export function HeroSection({
  onOpenAudit,
  simulateThreat,
  onNavigate,
}: HeroSectionProps) {
  return (
    <section id="sec-hero" className="flex min-h-screen items-center pt-16">
      <div className="mx-auto grid w-full max-w-[1440px] grid-cols-1 items-center px-5 py-12 sm:px-8 lg:grid-cols-12 lg:px-12">
        <div className="pointer-events-auto rounded-xl border border-hairline bg-obsidian/75 p-6 backdrop-blur-md sm:p-8 lg:col-span-6 lg:border-0 lg:bg-transparent lg:p-0 lg:backdrop-blur-none">
          {/* Status Pill */}
          <div
            id="hero-status-pill"
            data-testid="security-status-box"
            data-security-state={simulateThreat ? 'ISOLATED' : 'SECURE'}
            className={`hero-reveal mb-7 inline-flex items-center gap-2 rounded-full border bg-carbon/90 px-3 py-1 transition-colors ${
              simulateThreat ? 'border-crimsonAlert/40' : 'border-hairline'
            }`}
          >
            <span
              className={`h-2 w-2 rounded-full ${
                simulateThreat
                  ? 'threat-pulse bg-crimsonAlert'
                  : 'bg-emeraldSignal'
              }`}
            />
            <span className="font-mono text-[11px] tracking-wider text-zinc-300">
              {simulateThreat ? 'THREAT ACTIVE: ' : 'SYSTEM STATUS: '}
              <span
                className={`font-semibold ${
                  simulateThreat ? 'text-crimsonAlert' : 'text-emeraldSignal'
                }`}
              >
                {simulateThreat ? 'LOCKDOWN' : 'SECURED'}
              </span>
            </span>
          </div>

          {/* Crisp White Masked Headline */}
          <h1 className="mb-6 font-display text-4xl leading-[1.04] font-bold tracking-[-0.038em] text-[#FAFAFA] sm:text-5xl xl:text-[62px]">
            <span className="line-mask">
              <span className="line-inner hero-line">Autonomous Defense.</span>
            </span>
            <span className="line-mask">
              <span className="line-inner hero-line">
                Precision Cryptography.
              </span>
            </span>
          </h1>

          {/* Subcopy */}
          <p className="hero-reveal mb-9 max-w-xl text-sm leading-relaxed text-zinc-400 sm:text-base">
            <span className="font-mono text-xs text-zinc-200 sm:text-sm">
              [CYBER ENC-DEC]
            </span>{' '}
            protects mission-critical cloud workloads, distributed APIs, and
            enterprise infrastructure with autonomous threat isolation,
            continuous cryptographic verification, and post-quantum encryption.
          </p>

          {/* CTAs */}
          <div className="hero-reveal mb-10 flex flex-wrap items-center gap-3.5">
            <button
              type="button"
              onClick={onOpenAudit}
              className="inline-flex cursor-pointer items-center gap-2 rounded-md bg-[#FAFAFA] px-5 py-2.5 text-sm font-medium text-obsidian transition-all hover:-translate-y-0.5 hover:bg-zinc-200 active:translate-y-0"
            >
              <span>Request Audit</span>
              <span aria-hidden="true">→</span>
            </button>
            <a
              href="#sec-stage-1"
              onClick={(e) => {
                e.preventDefault();
                onNavigate('#sec-stage-1');
              }}
              className="rounded-md border border-hairline bg-carbon/60 px-5 py-2.5 text-sm font-medium text-zinc-200 transition-all hover:border-white/30 hover:bg-white/[0.04]"
            >
              Explore Architecture
            </a>
          </div>

          {/* Micro-Spec Strip */}
          <div className="hero-reveal flex flex-wrap items-center gap-x-4 gap-y-2 border-t border-hairline pt-5 font-mono text-[11px] tracking-wider text-zinc-500">
            <span>LATENCY &lt;12ms</span>
            <span className="text-zinc-700">•</span>
            <span>SOC 2 TYPE II</span>
            <span className="text-zinc-700">•</span>
            <span>ISO 27001</span>
            <span className="text-zinc-700">•</span>
            <span>UPTIME 99.999%</span>
          </div>
        </div>

        {/* Right 6 cols intentionally open for the 3D Vault */}
        <div className="hidden lg:col-span-6 lg:block" />
      </div>
    </section>
  );
}
