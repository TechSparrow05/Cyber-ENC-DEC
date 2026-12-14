const STANDARDS = [
  { code: 'SOC 2 TYPE II', note: 'AUDITED ANNUALLY' },
  { code: 'ISO 27001', note: 'CERTIFIED ISMS' },
  { code: 'OWASP ASVS', note: 'LEVEL 3 VERIFIED' },
  { code: 'FIPS 140-3', note: 'HSM CRYPTOGRAPHY' },
];

export function ComplianceStrip() {
  return (
    <section
      id="compliance"
      className="border-b border-hairline bg-carbon/40"
    >
      <div className="grid grid-cols-2 divide-x divide-y divide-white/[0.08] lg:grid-cols-4 lg:divide-y-0">
        {STANDARDS.map((item) => (
          <div
            key={item.code}
            className="gsap-box flex flex-col items-center justify-center p-6 text-center sm:p-8"
          >
            <span className="font-mono text-sm font-semibold tracking-wider text-white">
              {item.code}
            </span>
            <span className="mt-1 font-mono text-[10px] text-zinc-500">
              {item.note}
            </span>
          </div>
        ))}
      </div>
    </section>
  );
}
