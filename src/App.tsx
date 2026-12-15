import gsap from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';
import Lenis from 'lenis';
import { useCallback, useEffect, useRef, useState } from 'react';
import { Route, Routes, useLocation } from 'react-router-dom';
import {
  AttackLabPopover,
  type AttackPacketReadout,
  type AttackVectorType,
} from './components/AttackLabPopover';
import { AuditModal } from './components/AuditModal';
import { CryptoSandbox } from './components/CryptoSandbox';
import { EndpointAgentCard } from './components/EndpointAgentCard';
import { HeroSection } from './components/HeroSection';
import { Navbar } from './components/Navbar';
import { ReportRequestCard } from './components/ReportRequestCard';
import {
  SceneCanvas,
  type ChoreoState,
  type RuntimeState,
} from './components/SceneCanvas';
import { ScrollStory } from './components/ScrollStory';
import { StageIndicator } from './components/StageIndicator';
import { Telemetry } from './components/Telemetry';
import { ThreatToast } from './components/ThreatToast';
import { useSecurityTelemetry } from './hooks/useSecurityTelemetry';
import { supabase } from './lib/supabase';
import { BurnSecretPage } from './pages/BurnSecretPage';
import { SocDashboard } from './pages/SocDashboard';
import { StatusPage } from './pages/StatusPage';
import { handleSpotlightMove, scrambleElement } from './utils/effects';

gsap.registerPlugin(ScrollTrigger);

const INITIAL_CHOREO: ChoreoState = {
  vaultX: 1.85,
  vaultY: 0.05,
  vaultRotX: 0.24,
  vaultRotY: -0.52,
  camX: 0,
  camY: 0.35,
  camZ: 6.4,
  lookX: 0,
  lookY: 0,
  explode: 0.0,
  rotorSep: 0.0,
  pinRetract: 0.0,
  scannerActive: 0.0,
  crimsonMix: 0.0,
};

export function App() {
  const location = useLocation();
  const isHome = location.pathname === '/';

  const [isAuditOpen, setIsAuditOpen] = useState(false);
  const [attackLabOpen, setAttackLabOpen] = useState(false);
  const [manualThreat, setManualThreat] = useState(false);
  const [activeStageIdx, setActiveStageIdx] = useState(0);
  const [isSocAdmin, setIsSocAdmin] = useState(false);

  const {
    gatewayStatus,
    events,
    mitigatedCount,
    backendIsolated,
    setBackendIsolated,
    pushLocalEvent,
  } = useSecurityTelemetry();

  const simulateThreat = manualThreat || backendIsolated;

  const choreoRef = useRef<ChoreoState>({ ...INITIAL_CHOREO });
  const runtimeRef = useRef<RuntimeState>({
    threatMode: false,
    rotorBurst: 0,
    scrollProgress: 0,
  });

  const lenisRef = useRef<Lenis | null>(null);
  const progressBarRef = useRef<HTMLDivElement>(null);
  const hudTextRef = useRef<HTMLSpanElement | null>(null);

  useEffect(() => {
    if (!supabase) {
      return;
    }

    supabase.auth.getSession().then(({ data }) => {
      setIsSocAdmin(Boolean(data.session));
    });

    const { data: authListener } = supabase.auth.onAuthStateChange(
      (_event, session) => {
        setIsSocAdmin(Boolean(session));
      }
    );

    return () => {
      authListener.subscription.unsubscribe();
    };
  }, []);

  useEffect(() => {
    const handleContextMenu = (e: MouseEvent) => {
      if (!isSocAdmin) {
        e.preventDefault();
      }
    };

    window.addEventListener('contextmenu', handleContextMenu);
    return () => {
      window.removeEventListener('contextmenu', handleContextMenu);
    };
  }, [isSocAdmin]);

  useEffect(() => {
    runtimeRef.current.threatMode = simulateThreat;
    document.body.classList.toggle('threat-active', simulateThreat);
    return () => document.body.classList.remove('threat-active');
  }, [simulateThreat]);

  // Lenis + GSAP Master Timeline (active on '/')
  useEffect(() => {
    if (!isHome) return;

    const lenis = new Lenis({
      duration: 1.1,
      easing: (t) => Math.min(1, 1.001 - Math.pow(2, -10 * t)),
      smoothWheel: true,
    });
    lenisRef.current = lenis;
    lenis.on('scroll', ScrollTrigger.update);

    const tick = (time: number) => lenis.raf(time * 1000);
    gsap.ticker.add(tick);
    gsap.ticker.lagSmoothing(0);

    const choreo = choreoRef.current;

    const ctx = gsap.context(() => {
      gsap.from('.hero-line', {
        yPercent: 110,
        duration: 0.9,
        stagger: 0.12,
        ease: 'power4.out',
      });
      gsap.from('.hero-reveal', {
        y: 18,
        opacity: 0,
        duration: 0.75,
        stagger: 0.08,
        delay: 0.15,
        ease: 'power3.out',
      });

      const masterTL = gsap.timeline({
        scrollTrigger: {
          trigger: '#scroll-master',
          start: 'top top',
          end: 'bottom bottom',
          scrub: 1.15,
          onUpdate: (self) => {
            runtimeRef.current.scrollProgress = self.progress;
            if (progressBarRef.current) {
              progressBarRef.current.style.width = `${self.progress * 100}%`;
            }
            const idx = Math.min(5, Math.floor(self.progress * 5.8));
            setActiveStageIdx(idx);
          },
        },
      });

      masterTL.to(choreo, {
        vaultX: 1.65,
        vaultY: 0.0,
        vaultRotX: 0.35,
        vaultRotY: 0.45,
        camZ: 5.9,
        explode: 0.18,
        scannerActive: 1.0,
        crimsonMix: 0.0,
        duration: 1.5,
        ease: 'power1.inOut',
      });

      masterTL.to(choreo, {
        vaultX: -1.85,
        vaultY: 0.05,
        vaultRotX: 0.15,
        vaultRotY: 1.65,
        camZ: 5.05,
        explode: 0.08,
        scannerActive: 0.0,
        crimsonMix: 1.0,
        duration: 1.5,
        ease: 'power1.inOut',
      });

      masterTL.to(choreo, {
        vaultX: 1.85,
        vaultY: 0.0,
        vaultRotX: 0.25,
        vaultRotY: 2.8,
        camZ: 5.8,
        explode: 0.0,
        pinRetract: -0.1,
        crimsonMix: 0.0,
        duration: 1.5,
        ease: 'power1.inOut',
      });

      masterTL.to(choreo, {
        vaultX: 0.0,
        vaultY: 0.08,
        vaultRotX: 0.42,
        vaultRotY: 4.35,
        camX: 1.1,
        camY: 0.7,
        camZ: 7.4,
        explode: 1.38,
        rotorSep: 1.0,
        pinRetract: 1.0,
        crimsonMix: 0.0,
        duration: 1.8,
        ease: 'power1.inOut',
      });

      masterTL.to(choreo, {
        vaultX: 2.05,
        vaultY: -0.05,
        vaultRotX: 0.2,
        vaultRotY: 5.6,
        camX: 0.0,
        camY: 0.3,
        camZ: 6.2,
        explode: 0.0,
        rotorSep: 0.0,
        pinRetract: 0.0,
        duration: 1.4,
        ease: 'power1.inOut',
      });

      masterTL.to(choreo, {
        vaultX: 1.65,
        vaultY: 0.2,
        vaultRotX: 0.12,
        vaultRotY: 6.3,
        camZ: 6.8,
        duration: 1.0,
        ease: 'power1.inOut',
      });

      document.querySelectorAll('.draw-line-x').forEach((line) => {
        gsap.to(line, {
          scaleX: 1,
          duration: 0.9,
          ease: 'power3.out',
          scrollTrigger: { trigger: line, start: 'top 88%', once: true },
        });
      });

      document.querySelectorAll('.metric-fill').forEach((bar) => {
        const w = bar.getAttribute('data-width') || '90%';
        gsap.to(bar, {
          width: w,
          duration: 1.0,
          ease: 'power3.out',
          scrollTrigger: { trigger: bar, start: 'top 90%', once: true },
        });
      });

      document.querySelectorAll<HTMLElement>('.scramble-eyebrow').forEach((el) => {
        ScrollTrigger.create({
          trigger: el,
          start: 'top 90%',
          once: true,
          onEnter: () => scrambleElement(el),
        });
      });
    });

    return () => {
      ctx.revert();
      gsap.ticker.remove(tick);
      lenis.destroy();
      lenisRef.current = null;
    };
  }, [isHome]);

  useEffect(() => {
    if (!lenisRef.current) return;
    if (isAuditOpen) {
      lenisRef.current.stop();
    } else {
      lenisRef.current.start();
    }
  }, [isAuditOpen]);

  const smoothScrollTo = useCallback((selector: string) => {
    const el = document.querySelector(selector);
    if (!el) return;
    if (lenisRef.current) {
      lenisRef.current.scrollTo(el, { offset: 0 });
    } else {
      el.scrollIntoView({ behavior: 'smooth' });
    }
  }, []);

  const triggerRotorBurst = useCallback(() => {
    runtimeRef.current.rotorBurst = 1.0;
  }, []);

  // Multi-Vector Attack Lab Execution
  const handleTriggerAttack = useCallback(
    async (vector: AttackVectorType): Promise<AttackPacketReadout> => {
      triggerRotorBurst();
      setManualThreat(true);

      try {
        if (vector === 'SQLI' || vector === 'XSS') {
          const payloadText =
            vector === 'SQLI'
              ? 'SELECT * FROM users UNION SELECT password FROM admin'
              : '<script>alert("xss_probe")</script>';
          const res = await fetch('/api/encrypt', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ text: payloadText }),
          });
          const body = (await res.json()) as {
            status?: string;
            vector?: string;
            riskScore?: number;
            breakdown?: string[];
            blockedUntil?: string | null;
          };
          if (res.status === 403) setBackendIsolated(true);
          return {
            httpStatus: res.status,
            status: body.status || 'ISOLATED',
            vector: body.vector || vector,
            riskScore: body.riskScore ?? 100,
            breakdown: body.breakdown ?? [`${vector}_SIGNATURE (+100)`],
            blockedUntil: body.blockedUntil ?? null,
          };
        }

        if (vector === 'RATE_BURST') {
          let lastRes: Response | null = null;
          let lastBody: Record<string, unknown> = {};
          for (let i = 0; i < 38; i++) {
            const res = await fetch('/api/encrypt', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ text: `burst_${i}` }),
            });
            lastRes = res;
            if (res.status === 403) {
              lastBody = (await res.json()) as Record<string, unknown>;
              setBackendIsolated(true);
              break;
            }
          }
          return {
            httpStatus: lastRes?.status ?? 403,
            status: String(lastBody.status || 'ISOLATED'),
            vector: String(lastBody.vector || 'RATE_BURST'),
            riskScore: Number(lastBody.riskScore ?? 100),
            breakdown: Array.isArray(lastBody.breakdown)
              ? lastBody.breakdown.map(String)
              : ['RATE_BURST_CRITICAL (+100)'],
            blockedUntil: (lastBody.blockedUntil as string) ?? null,
          };
        }

        // REVOKED_JWT
        const mintRes = await fetch('/api/auth/test-token', { method: 'POST' });
        const { token } = (await mintRes.json()) as { token: string };
        await fetch('/api/auth/revoke', {
          method: 'POST',
          headers: { Authorization: `Bearer ${token}` },
        });
        const pingRes = await fetch('/api/auth/protected-ping', {
          headers: { Authorization: `Bearer ${token}` },
        });
        const pingBody = (await pingRes.json()) as {
          status?: string;
          vector?: string;
          riskScore?: number;
          breakdown?: string[];
        };
        return {
          httpStatus: pingRes.status,
          status: pingBody.status || 'REVOKED',
          vector: pingBody.vector || 'REVOKED_JWT',
          riskScore: pingBody.riskScore ?? 85,
          breakdown: pingBody.breakdown ?? ['REVOKED_BEARER_TOKEN (+85)'],
        };
      } catch {
        pushLocalEvent(
          'ISOLATED',
          'STAGE_02_DETECTION',
          `Local fallback: Simulated ${vector} attack blocked`,
          100
        );
        return {
          httpStatus: 403,
          status: 'ISOLATED',
          vector,
          riskScore: 100,
          breakdown: [`${vector}_LOCAL_SIMULATION (+100)`],
        };
      }
    },
    [pushLocalEvent, setBackendIsolated, triggerRotorBurst]
  );

  const handleReleaseQuarantine = useCallback(async () => {
    setManualThreat(false);
    setBackendIsolated(false);
    try {
      await fetch('/api/reset-quarantine', { method: 'POST' });
    } catch {
      pushLocalEvent(
        'SECURE',
        'STAGE_05_RECOVERY',
        'Local fallback: Quarantine cleared',
        0
      );
    }
  }, [pushLocalEvent, setBackendIsolated]);

  const isAlertHud = simulateThreat || activeStageIdx === 2;

  return (
    <div className="relative min-h-screen bg-obsidian text-[#FAFAFA] selection:bg-white selection:text-obsidian">
      <div className="arch-grid-bg" aria-hidden="true" />
      <SceneCanvas
        choreoRef={choreoRef}
        runtimeRef={runtimeRef}
        hudTextRef={hudTextRef}
      />
      <div className="film-grain" aria-hidden="true" />
      {isHome && (
        <div ref={progressBarRef} id="scroll-progress-bar" aria-hidden="true" />
      )}

      <Navbar
        onOpenAudit={() => setIsAuditOpen(true)}
        simulateThreat={simulateThreat}
        onToggleAttackLab={() => setAttackLabOpen((prev) => !prev)}
        onNavigate={smoothScrollTo}
      />

      <AttackLabPopover
        isOpen={attackLabOpen}
        onClose={() => setAttackLabOpen(false)}
        onTriggerAttack={handleTriggerAttack}
        onReleaseQuarantine={handleReleaseQuarantine}
        simulateThreat={simulateThreat}
      />

      {simulateThreat && <ThreatToast events={events} />}

      <Routes>
        <Route
          path="/"
          element={
            <>
              <StageIndicator
                activeIdx={activeStageIdx}
                simulateThreat={simulateThreat}
                onSelectTarget={smoothScrollTo}
              />

              <div
                id="live-hud-readout"
                className="pointer-events-none fixed bottom-5 left-6 z-40 hidden items-center gap-2.5 rounded-md border border-hairline bg-carbon/80 px-3.5 py-2 font-mono text-[10px] tracking-wider text-zinc-400 backdrop-blur-md md:flex"
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    isAlertHud
                      ? 'threat-pulse bg-crimsonAlert'
                      : 'bg-emeraldSignal'
                  }`}
                />
                <span ref={hudTextRef}>
                  SCROLL: 00.0% // STAGE_00: HERO // VAULT_EXPLODE: 0.00 // CAM_Z: 6.40
                </span>
              </div>

              <main id="scroll-master" className="pointer-events-none relative z-10">
                <HeroSection
                  onOpenAudit={() => setIsAuditOpen(true)}
                  simulateThreat={simulateThreat}
                  onNavigate={smoothScrollTo}
                />

                <ScrollStory />

                <section
                  id="sec-sandbox"
                  className="flex min-h-screen items-center py-24"
                >
                  <div className="mx-auto grid w-full max-w-[1440px] grid-cols-1 items-center gap-8 px-5 sm:px-8 lg:grid-cols-12 lg:px-12">
                    <div className="pointer-events-auto space-y-6 lg:col-span-7">
                      <CryptoSandbox
                        onRotorBurst={triggerRotorBurst}
                        gatewayStatus={gatewayStatus}
                      />
                      <Telemetry
                        simulateThreat={simulateThreat}
                        gatewayStatus={gatewayStatus}
                        mitigatedCount={mitigatedCount}
                        events={events}
                      />
                      <EndpointAgentCard />
                      <ReportRequestCard />
                    </div>
                    <div className="hidden lg:col-span-5 lg:block" />
                  </div>
                </section>

                <section id="sec-deploy" className="pt-20 pb-12">
                  <div className="mx-auto max-w-[1440px] px-5 sm:px-8 lg:px-12">
                    <div
                      onMouseMove={handleSpotlightMove}
                      className="editorial-card pointer-events-auto mb-10 max-w-3xl rounded-2xl p-8 sm:p-12 lg:p-16"
                    >
                      <div className="relative z-10">
                        <span
                          className="scramble-eyebrow font-mono text-[11px] tracking-widest text-emeraldSignal uppercase"
                          data-text="06 // AUTONOMOUS MITIGATION & DEPLOYMENT"
                        >
                          06 // AUTONOMOUS MITIGATION &amp; DEPLOYMENT
                        </span>
                        <h2 className="mt-3 mb-5 font-display text-3xl font-bold tracking-[-0.03em] text-white sm:text-4xl lg:text-5xl">
                          Deploy Autonomous Defense.
                        </h2>
                        <p className="mb-8 max-w-xl text-sm leading-relaxed text-zinc-400 sm:text-base">
                          Harden your cloud infrastructure, distributed APIs, and
                          cryptographic key management with a direct architecture
                          audit from our security engineering team.
                        </p>
                        <div className="flex flex-wrap items-center gap-4">
                          <button
                            type="button"
                            onClick={() => setIsAuditOpen(true)}
                            className="inline-flex cursor-pointer items-center gap-2 rounded-md bg-[#FAFAFA] px-6 py-3 text-sm font-medium text-obsidian transition-colors hover:bg-zinc-200"
                          >
                            <span>Book Security Audit</span>
                            <span>→</span>
                          </button>
                          <a
                            href="#sec-hero"
                            onClick={(e) => {
                              e.preventDefault();
                              smoothScrollTo('#sec-hero');
                            }}
                            className="rounded-md border border-hairline px-5 py-3 font-mono text-xs text-zinc-300 transition-colors hover:border-white/30 hover:text-white"
                          >
                            RETURN_TO_TOP ↑
                          </a>
                        </div>
                      </div>
                    </div>

                    <div className="pointer-events-auto mb-12 grid grid-cols-2 divide-x divide-y divide-white/[0.08] overflow-hidden rounded-xl border border-hairline bg-carbon/75 backdrop-blur-md lg:grid-cols-4 lg:divide-y-0">
                      <div className="p-5 text-center sm:p-6">
                        <div className="font-mono text-xs font-semibold tracking-wider text-white sm:text-sm">
                          ISO 27001
                        </div>
                        <div className="mt-1 font-mono text-[10px] text-zinc-500">
                          CERTIFIED ISMS
                        </div>
                      </div>
                      <div className="p-5 text-center sm:p-6">
                        <div className="font-mono text-xs font-semibold tracking-wider text-white sm:text-sm">
                          SOC 2 TYPE II
                        </div>
                        <div className="mt-1 font-mono text-[10px] text-zinc-500">
                          AUDITED ANNUALLY
                        </div>
                      </div>
                      <div className="p-5 text-center sm:p-6">
                        <div className="font-mono text-xs font-semibold tracking-wider text-white sm:text-sm">
                          OWASP ASVS
                        </div>
                        <div className="mt-1 font-mono text-[10px] text-zinc-500">
                          LEVEL 3 VERIFIED
                        </div>
                      </div>
                      <div className="p-5 text-center sm:p-6">
                        <div className="font-mono text-xs font-semibold tracking-wider text-white sm:text-sm">
                          FIPS 140-3
                        </div>
                        <div className="mt-1 font-mono text-[10px] text-zinc-500">
                          HSM CRYPTOGRAPHY
                        </div>
                      </div>
                    </div>

                    <footer className="pointer-events-auto flex flex-col items-start justify-between gap-4 border-t border-hairline pt-8 font-mono text-[11px] text-zinc-500 sm:flex-row sm:items-center">
                      <div className="font-semibold text-zinc-300">
                        [CYBER ENC-DEC]{' '}
                        <span className="font-normal text-zinc-600">
                          // SEC_ARCH v4.2
                        </span>
                      </div>
                      <div>
                        © 2026 [CYBER ENC-DEC] INC. · Developer at ATC Factory ·
                        ALL SYSTEMS OPERATIONAL.
                      </div>
                    </footer>
                  </div>
                </section>
              </main>
            </>
          }
        />

        <Route
          path="/secret/:id"
          element={<BurnSecretPage onPurgePulse={triggerRotorBurst} />}
        />
        <Route path="/soc" element={<SocDashboard />} />
        <Route path="/status" element={<StatusPage />} />
      </Routes>

      <AuditModal isOpen={isAuditOpen} onClose={() => setIsAuditOpen(false)} />
    </div>
  );
}

export default App;
