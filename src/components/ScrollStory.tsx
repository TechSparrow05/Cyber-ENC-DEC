import { handleSpotlightMove } from '../utils/effects';

export function ScrollStory() {
  return (
    <>
      {/* 14% - 29% | STAGE 01: SURFACE MONITORING (Text Left, Vault Right) */}
      <section id="sec-stage-1" className="flex min-h-screen items-center py-20">
        <div className="mx-auto grid w-full max-w-[1440px] grid-cols-1 items-center px-5 sm:px-8 lg:grid-cols-12 lg:px-12">
          <div className="pointer-events-auto lg:col-span-5">
            <div
              onMouseMove={handleSpotlightMove}
              className="editorial-card stage-card rounded-xl p-7 sm:p-9"
            >
              <div className="relative z-10">
                <div className="mb-4 flex items-center justify-between font-mono text-[11px] tracking-widest">
                  <span
                    className="scramble-eyebrow text-emeraldSignal"
                    data-text="01 // SURFACE MONITORING"
                  >
                    01 // SURFACE MONITORING
                  </span>
                  <span className="text-zinc-500">SCANNER_SWEEP</span>
                </div>
                <h2 className="mb-4 font-display text-2xl font-bold tracking-tight text-white sm:text-3xl">
                  Continuous Attack Surface Discovery
                </h2>
                <p className="mb-6 text-sm leading-relaxed text-zinc-400">
                  Every ephemeral container, cloud workload, and shadow API
                  endpoint is indexed continuously. Outer armor shutters unlatch
                  for zero-latency posture telemetry across all 48 global edge
                  PoPs.
                </p>

                <div className="draw-line-x mb-6 h-px w-full bg-white/10" />

                <div className="space-y-4 font-mono text-xs">
                  <div>
                    <div className="mb-1.5 flex justify-between">
                      <span className="text-zinc-500">ENDPOINTS MAPPED</span>
                      <span className="text-white">14,820 ACTIVE</span>
                    </div>
                    <div className="h-1 w-full overflow-hidden rounded-full border border-hairline bg-obsidian">
                      <div
                        className="metric-fill h-full w-0 bg-emeraldSignal"
                        data-width="94%"
                      />
                    </div>
                  </div>
                  <div>
                    <div className="mb-1.5 flex justify-between">
                      <span className="text-zinc-500">SCAN CADENCE</span>
                      <span className="text-emeraldSignal">
                        40ms DETERMINISTIC
                      </span>
                    </div>
                    <div className="h-1 w-full overflow-hidden rounded-full border border-hairline bg-obsidian">
                      <div
                        className="metric-fill h-full w-0 bg-silverBrushed"
                        data-width="88%"
                      />
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
          <div className="hidden lg:col-span-7 lg:block" />
        </div>
      </section>

      {/* 29% - 44% | STAGE 02: THREAT DETECTION (Vault Left, Text Right) */}
      <section id="sec-stage-2" className="flex min-h-screen items-center py-20">
        <div className="mx-auto grid w-full max-w-[1440px] grid-cols-1 items-center px-5 sm:px-8 lg:grid-cols-12 lg:px-12">
          <div className="hidden lg:col-span-7 lg:block" />
          <div className="pointer-events-auto lg:col-span-5">
            <div
              onMouseMove={handleSpotlightMove}
              className="editorial-card stage-card rounded-xl border-crimsonAlert/25 p-7 sm:p-9"
            >
              <div className="relative z-10">
                <div className="mb-4 flex items-center justify-between font-mono text-[11px] tracking-widest">
                  <span className="flex items-center gap-2 text-crimsonAlert">
                    <span className="threat-pulse h-2 w-2 rounded-full bg-crimsonAlert" />
                    <span
                      className="scramble-eyebrow"
                      data-text="02 // THREAT DETECTION"
                    >
                      02 // THREAT DETECTION
                    </span>
                  </span>
                  <span className="text-crimsonAlert/80">ANOMALY_ACTIVE</span>
                </div>
                <h2 className="mb-4 font-display text-2xl font-bold tracking-tight text-white sm:text-3xl">
                  Real-Time Behavioral Anomaly Detection
                </h2>
                <p className="mb-6 text-sm leading-relaxed text-zinc-400">
                  Inner cryptographic rotors accelerate as hostile vectors strike
                  the outer smoked-glass barrier. Token replay, credential
                  stuffing, and zero-day entropy spikes are intercepted before
                  execution.
                </p>

                <div className="draw-line-x mb-6 h-px w-full bg-crimsonAlert/25" />

                <div className="grid grid-cols-2 gap-3 font-mono text-xs">
                  <div className="rounded-lg border border-crimsonAlert/25 bg-obsidian/80 p-3">
                    <div className="mb-1 text-[10px] text-zinc-500">
                      SIGNATURE MATCH
                    </div>
                    <div className="font-semibold text-crimsonAlert">
                      99.98% CONF
                    </div>
                  </div>
                  <div className="rounded-lg border border-hairline bg-obsidian/80 p-3">
                    <div className="mb-1 text-[10px] text-zinc-500">
                      PACKET ANOMALY
                    </div>
                    <div className="font-semibold text-white">&lt; 3.4ms FLAG</div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* 44% - 59% | STAGE 03: AUTONOMOUS ISOLATION (Text Left, Vault Right) */}
      <section id="sec-stage-3" className="flex min-h-screen items-center py-20">
        <div className="mx-auto grid w-full max-w-[1440px] grid-cols-1 items-center px-5 sm:px-8 lg:grid-cols-12 lg:px-12">
          <div className="pointer-events-auto lg:col-span-5">
            <div
              onMouseMove={handleSpotlightMove}
              className="editorial-card stage-card rounded-xl p-7 sm:p-9"
            >
              <div className="relative z-10">
                <div className="mb-4 flex items-center justify-between font-mono text-[11px] tracking-widest">
                  <span
                    className="scramble-eyebrow text-emeraldSignal"
                    data-text="03 // AUTONOMOUS ISOLATION"
                  >
                    03 // AUTONOMOUS ISOLATION
                  </span>
                  <span className="text-zinc-500">PLATES_SEALED</span>
                </div>
                <h2 className="mb-4 font-display text-2xl font-bold tracking-tight text-white sm:text-3xl">
                  Mechanical Micro-Segmentation Lockdown
                </h2>
                <p className="mb-6 text-sm leading-relaxed text-zinc-400">
                  All six carbon-titanium shutters and eight radial locking
                  pistons snap shut instantaneously, quarantining compromised
                  pods while verified production traffic flows uninterrupted.
                </p>

                <div className="draw-line-x mb-6 h-px w-full bg-white/10" />

                <div className="space-y-4 font-mono text-xs">
                  <div>
                    <div className="mb-1.5 flex justify-between">
                      <span className="text-zinc-500">ISOLATION TIME</span>
                      <span className="text-emeraldSignal">6.4ms AVG</span>
                    </div>
                    <div className="h-1 w-full overflow-hidden rounded-full border border-hairline bg-obsidian">
                      <div
                        className="metric-fill h-full w-0 bg-emeraldSignal"
                        data-width="98%"
                      />
                    </div>
                  </div>
                  <div>
                    <div className="mb-1.5 flex justify-between">
                      <span className="text-zinc-500">BLAST RADIUS</span>
                      <span className="text-white">0.00% CONTAINED</span>
                    </div>
                    <div className="h-1 w-full overflow-hidden rounded-full border border-hairline bg-obsidian">
                      <div
                        className="metric-fill h-full w-0 bg-white"
                        data-width="100%"
                      />
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
          <div className="hidden lg:col-span-7 lg:block" />
        </div>
      </section>

      {/* 59% - 76% | STAGE 04: EXPLODED TEARDOWN (Vault Centered, Split HUD) */}
      <section
        id="sec-stage-4"
        className="flex min-h-[145vh] flex-col justify-center py-24"
      >
        <div className="mx-auto w-full max-w-[1440px] px-5 sm:px-8 lg:px-12">
          <div className="pointer-events-auto mx-auto mb-12 max-w-2xl text-center lg:mb-16">
            <span
              className="scramble-eyebrow font-mono text-[11px] tracking-widest text-silverBrushed uppercase"
              data-text="04 // END-TO-END ENCRYPTION — HARDWARE TEARDOWN"
            >
              04 // END-TO-END ENCRYPTION — HARDWARE TEARDOWN
            </span>
            <h2 className="mt-3 font-display text-3xl font-bold tracking-tight text-white sm:text-4xl">
              Inside the Cryptographic Enclave
            </h2>
          </div>

          <div className="grid grid-cols-1 items-center gap-6 lg:grid-cols-12">
            {/* Left Callouts */}
            <div className="pointer-events-auto space-y-5 lg:col-span-4">
              <div
                onMouseMove={handleSpotlightMove}
                className="editorial-card teardown-card rounded-xl p-6"
              >
                <div className="relative z-10">
                  <div className="mb-2 font-mono text-[10px] tracking-widest text-zinc-500">
                    LAYER_01 // OUTER_SHELL
                  </div>
                  <h3 className="mb-2 font-display text-lg font-semibold text-white">
                    AES-256-GCM Hardware Enclave
                  </h3>
                  <p className="text-xs leading-relaxed text-zinc-400">
                    Beveled carbon-titanium shielding isolates memory pages from
                    side-channel inspection and physical bus probing.
                  </p>
                </div>
              </div>

              <div
                onMouseMove={handleSpotlightMove}
                className="editorial-card teardown-card rounded-xl p-6"
              >
                <div className="relative z-10">
                  <div className="mb-2 font-mono text-[10px] tracking-widest text-zinc-500">
                    LAYER_02 // GIMBAL_CIPHER
                  </div>
                  <h3 className="mb-2 font-display text-lg font-semibold text-white">
                    Kyber-1024 Post-Quantum Rotors
                  </h3>
                  <p className="text-xs leading-relaxed text-zinc-400">
                    Three concentric lattice-key exchange rotors continuously
                    rotate ephemeral session keys every 90 seconds.
                  </p>
                </div>
              </div>
            </div>

            {/* Center Space Reserved for Exploded 3D Vault */}
            <div className="hidden h-[360px] lg:col-span-4 lg:block" />

            {/* Right Callout */}
            <div className="pointer-events-auto space-y-5 lg:col-span-4">
              <div
                onMouseMove={handleSpotlightMove}
                className="editorial-card teardown-card rounded-xl p-6"
              >
                <div className="relative z-10">
                  <div className="mb-2 font-mono text-[10px] tracking-widest text-emeraldSignal">
                    LAYER_03 // QUANTUM_CORE
                  </div>
                  <h3 className="mb-2 font-display text-lg font-semibold text-white">
                    Zero-Knowledge Key Core
                  </h3>
                  <p className="text-xs leading-relaxed text-zinc-400">
                    Split-knowledge HSM quorum ensures plaintext private keys
                    never leave the central crystal enclave—not even during
                    updates.
                  </p>
                  <div className="mt-4 flex items-center justify-between border-t border-hairline pt-3 font-mono text-[11px]">
                    <span className="text-zinc-500">FIPS 140-3 LEVEL 3</span>
                    <span className="text-emeraldSignal">VERIFIED</span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>
    </>
  );
}
