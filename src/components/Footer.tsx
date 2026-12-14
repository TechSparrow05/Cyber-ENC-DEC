interface FooterProps {
  onOpenAudit: () => void;
}

const CURRENT_YEAR = new Date().getFullYear();

export function Footer({ onOpenAudit }: FooterProps) {
  return (
    <footer id="contact" className="bg-[#09090B]">
      <div className="mx-auto max-w-[1440px] px-4 py-12 sm:px-6 lg:px-10">
        <div className="flex flex-col justify-between gap-8 md:flex-row md:items-center">
          <div>
            <div className="flex items-center gap-2.5">
              <span className="font-mono text-sm font-semibold tracking-wider text-[#FAFAFA]">
                [CYBER ENC-DEC]
              </span>
              <span className="font-mono text-[10px] tracking-widest text-[#71717A]">
                SEC_ARCH v4.2
              </span>
            </div>
            <p className="mt-2 max-w-md text-xs leading-relaxed text-[#A1A1AA]">
              Autonomous Zero-Trust security, post-quantum API encryption, and
              24/7 managed threat response for enterprise infrastructure.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-6 text-xs text-[#A1A1AA]">
            <a href="#solutions" className="transition hover:text-[#FAFAFA]">
              Solutions
            </a>
            <a href="#architecture" className="transition hover:text-[#FAFAFA]">
              Architecture
            </a>
            <a href="#live-sandbox" className="transition hover:text-[#FAFAFA]">
              Live Sandbox
            </a>
            <a href="#threat-intel" className="transition hover:text-[#FAFAFA]">
              Threat Intel
            </a>
            <button
              type="button"
              onClick={onOpenAudit}
              className="cursor-pointer font-mono text-xs font-medium text-[#FAFAFA] transition hover:text-[#A1A1AA]"
            >
              Book Audit →
            </button>
          </div>
        </div>

        <div className="mt-10 flex flex-col items-start justify-between gap-3 border-t border-white/[0.08] pt-6 sm:flex-row sm:items-center">
          <p className="font-mono text-[11px] text-[#71717A]">
            © {CURRENT_YEAR} CYBER ENC-DEC SECURITY · Developer at ATC Factory
          </p>
          <div className="flex items-center gap-2 font-mono text-[11px] text-[#10B981]">
            <span className="h-1.5 w-1.5 rounded-full bg-[#10B981]" />
            ALL SYSTEMS OPERATIONAL // SOC-GLOBAL-01
          </div>
        </div>
      </div>
    </footer>
  );
}
