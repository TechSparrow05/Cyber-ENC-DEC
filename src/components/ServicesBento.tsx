import { handleSpotlightMove } from '../utils/effects';

const BENTO_MODULES = [
  {
    id: 'bento-1',
    num: 'MODULE // 01',
    badge: 'FIPS 140-3 L3',
    title: 'Cryptographic Key Vault',
    description:
      'Dedicated HSM-backed key orchestration with deterministic rotation, split-knowledge quorum approvals, and zero-knowledge audit trails for every decryption event.',
    span: 'md:col-span-7 border-b md:border-r',
  },
  {
    id: 'bento-2',
    num: 'MODULE // 02',
    badge: 'mTLS 1.3',
    title: 'Autonomous Micro-Segmentation',
    description:
      'Service-to-service identity attestation that replaces static perimeter firewalls with short-lived cryptographic certificates.',
    span: 'md:col-span-5 border-b',
  },
  {
    id: 'bento-3',
    num: 'MODULE // 03',
    badge: '24/7 SOC',
    title: 'Active Threat Hunting',
    description:
      'Automated telemetry correlation paired with senior incident responders to neutralize persistent adversaries before exfiltration.',
    span: 'md:col-span-5 border-b md:border-b-0 md:border-r',
  },
  {
    id: 'bento-4',
    num: 'MODULE // 04',
    badge: 'POST-QUANTUM',
    title: 'Cloud & API Shield',
    description:
      'Drop-in edge proxy protecting REST, GraphQL, and gRPC endpoints with hybrid lattice-based key exchange and schema-level payload inspection.',
    span: 'md:col-span-7',
  },
];

export function ServicesBento() {
  return (
    <section id="solutions" className="border-b border-hairline">
      <div className="border-b border-hairline p-6 sm:p-10 lg:p-14">
        <span className="font-mono text-[11px] tracking-widest text-zinc-500 uppercase">
          CORE CAPABILITIES
        </span>
        <h2
          className="scramble-text mt-2 font-display text-2xl font-bold tracking-tight text-white sm:text-3xl"
          data-text="Engineered for High-Assurance Infrastructure"
        >
          Engineered for High-Assurance Infrastructure
        </h2>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-12">
        {BENTO_MODULES.map((mod) => (
          <div
            key={mod.id}
            onMouseMove={handleSpotlightMove}
            className={`gsap-box spotlight-box hover-lift corner-ticks border-hairline bg-obsidian/60 p-6 sm:p-10 ${mod.span}`}
          >
            <span className="tick tick-tl" />
            <span className="tick tick-tr" />
            <span className="tick tick-bl" />
            <span className="tick tick-br" />
            <div className="relative z-10">
              <div className="mb-6 flex items-center justify-between">
                <span className="font-mono text-xs text-zinc-400">{mod.num}</span>
                <span className="rounded border border-hairline bg-carbon px-2 py-0.5 font-mono text-[10px] text-zinc-300">
                  {mod.badge}
                </span>
              </div>
              <h3 className="mb-3 font-display text-xl font-semibold text-white">
                {mod.title}
              </h3>
              <p className="max-w-xl text-sm leading-relaxed text-zinc-400">
                {mod.description}
              </p>
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}
