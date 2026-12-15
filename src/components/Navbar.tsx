import { Menu, X } from 'lucide-react';
import { useState } from 'react';
import { Link, useLocation } from 'react-router-dom';

interface NavbarProps {
  onOpenAudit: () => void;
  simulateThreat: boolean;
  onToggleAttackLab: () => void;
  onNavigate: (selector: string) => void;
}

const NAV_LINKS = [
  { label: 'Architecture', href: '#sec-stage-1' },
  { label: 'Threat Intel', href: '#sec-stage-2' },
  { label: 'Hardware Core', href: '#sec-stage-4' },
  { label: 'Live Sandbox', href: '#sec-sandbox' },
  { label: 'Deploy', href: '#sec-deploy' },
];

export function Navbar({
  onOpenAudit,
  simulateThreat,
  onToggleAttackLab,
  onNavigate,
}: NavbarProps) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const location = useLocation();
  const isHome = location.pathname === '/';

  const handleLinkClick = (href: string) => {
    setMobileOpen(false);
    onNavigate(href);
  };

  return (
    <header className="fixed top-0 right-0 left-0 z-50 border-b border-hairline bg-obsidian/75 backdrop-blur-md">
      <div className="mx-auto flex h-16 max-w-[1440px] items-center justify-between gap-4 px-4 sm:px-6 lg:px-8">
        {/* Left: Brand Identity */}
        <Link
          to="/"
          onClick={() => {
            if (isHome) onNavigate('#sec-hero');
          }}
          className="group flex shrink-0 items-center gap-3 focus:outline-none"
        >
          <div className="flex h-8 w-8 items-center justify-center rounded-md border border-hairline bg-carbon transition-colors group-hover:border-white/30">
            <svg
              className="h-4 w-4 text-white"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.75"
              strokeLinecap="square"
            >
              <path d="M12 2L4 5.5V11.5C4 16.5 7.4 20.8 12 22C16.6 20.8 20 16.5 20 11.5V5.5L12 2Z" />
              <path d="M9.5 9.5L8 11L9.5 12.5" />
              <path d="M14.5 9.5L16 11L14.5 12.5" />
            </svg>
          </div>
          <div className="flex flex-col">
            <span className="whitespace-nowrap font-mono text-xs leading-none font-semibold tracking-wider text-white sm:text-sm">
              [CYBER ENC-DEC]
            </span>
            <span className="mt-1 whitespace-nowrap font-mono text-[10px] leading-none tracking-widest text-zinc-500">
              SEC_ARCH v4.2
            </span>
          </div>
        </Link>

        {/* Center: Anchor Links + Status & SOC */}
        <nav className="hidden items-center gap-6 text-xs font-medium text-zinc-400 lg:flex">
          {isHome &&
            NAV_LINKS.map((link) => (
              <a
                key={link.href}
                href={link.href}
                onClick={(e) => {
                  e.preventDefault();
                  handleLinkClick(link.href);
                }}
                className="whitespace-nowrap transition-colors hover:text-white"
              >
                {link.label}
              </a>
            ))}
          <Link
            to="/status"
            className="whitespace-nowrap font-mono text-[11px] text-zinc-400 transition-colors hover:text-emeraldSignal"
          >
            Status
          </Link>
          <Link
            to="/soc"
            className="whitespace-nowrap font-mono text-[11px] text-zinc-400 transition-colors hover:text-white"
          >
            SOC
          </Link>
        </nav>

        {/* Right: Attack Lab Trigger + Book Security Audit CTA */}
        <div className="flex shrink-0 items-center gap-3">
          <button
            id="threat-toggle-btn"
            data-testid="attack-lab-toggle"
            type="button"
            onClick={onToggleAttackLab}
            className={`hidden cursor-pointer items-center gap-2 rounded-full border px-3 py-1.5 font-mono text-[11px] font-medium transition-all sm:inline-flex ${
              simulateThreat
                ? 'border-crimsonAlert/50 bg-crimsonAlert/15 text-crimsonAlert'
                : 'border-hairline bg-carbon text-zinc-300 hover:border-white/25'
            }`}
          >
            <span
              className={`h-2 w-2 rounded-full ${
                simulateThreat
                  ? 'threat-pulse bg-crimsonAlert'
                  : 'bg-emeraldSignal'
              }`}
            />
            <span>{simulateThreat ? 'Attack Lab: ISOLATED' : 'Attack Lab'}</span>
          </button>

          <button
            type="button"
            onClick={onOpenAudit}
            className="shrink-0 cursor-pointer whitespace-nowrap rounded-md bg-[#FAFAFA] px-3.5 py-2 text-xs font-medium text-obsidian transition-all hover:bg-zinc-200 active:scale-[0.98]"
          >
            Book Security Audit
          </button>

          <button
            type="button"
            aria-label="Toggle Menu"
            aria-expanded={mobileOpen}
            onClick={() => setMobileOpen((prev) => !prev)}
            className="rounded-md border border-hairline p-2 text-zinc-300 transition-colors hover:text-white lg:hidden"
          >
            {mobileOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
          </button>
        </div>
      </div>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="space-y-3 border-t border-hairline bg-obsidian/95 px-5 py-4 backdrop-blur-lg lg:hidden">
          <div className="flex flex-col space-y-2.5 text-sm text-zinc-300">
            {isHome &&
              NAV_LINKS.map((link) => (
                <a
                  key={link.href}
                  href={link.href}
                  onClick={(e) => {
                    e.preventDefault();
                    handleLinkClick(link.href);
                  }}
                  className="py-1 hover:text-white"
                >
                  {link.label}
                </a>
              ))}
            <Link
              to="/status"
              onClick={() => setMobileOpen(false)}
              className="py-1 font-mono text-xs text-emeraldSignal"
            >
              Status
            </Link>
            <Link
              to="/soc"
              onClick={() => setMobileOpen(false)}
              className="py-1 font-mono text-xs text-zinc-200"
            >
              SOC Admin
            </Link>
          </div>
          <div className="flex items-center justify-between border-t border-hairline pt-3">
            <span className="font-mono text-xs text-zinc-400">ATTACK LAB</span>
            <button
              type="button"
              onClick={() => {
                setMobileOpen(false);
                onToggleAttackLab();
              }}
              className="cursor-pointer rounded border border-hairline bg-carbon px-3 py-1.5 font-mono text-xs text-zinc-200"
            >
              {simulateThreat ? 'ISOLATED' : 'OPEN LAB'}
            </button>
          </div>
        </div>
      )}
    </header>
  );
}
