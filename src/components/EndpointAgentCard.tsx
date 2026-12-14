import { useEffect, useState } from 'react';
import { handleSpotlightMove } from '../utils/effects';

export interface AgentReleaseInfo {
  available: boolean;
  filename: string;
  version: string;
  sizeBytes?: number;
  sha256?: string;
  downloadUrl?: string;
  buildHint?: string;
}

export function EndpointAgentCard() {
  const [release, setRelease] = useState<AgentReleaseInfo | null>(null);
  const [copiedCli, setCopiedCli] = useState(false);

  useEffect(() => {
    let active = true;
    fetch('/api/agent/release-info')
      .then((r) => (r.ok ? r.json() : null))
      .then((data: AgentReleaseInfo | null) => {
        if (active && data) setRelease(data);
      })
      .catch(() => {
        // Ignore if offline
      });
    return () => {
      active = false;
    };
  }, []);

  const cliSnippet =
    'npm run agent:init -- --key CED-NODE-XXXX-XXXX --watch ./target-folder';

  return (
    <div
      onMouseMove={handleSpotlightMove}
      className="editorial-card rounded-xl p-6"
    >
      <div className="relative z-10">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div>
            <span className="font-mono text-[10px] tracking-widest text-emeraldSignal uppercase">
              ENDPOINT TELEMETRY &amp; SCOPED FIM
            </span>
            <h3 className="mt-1 font-display text-lg font-bold text-white">
              Deploy Endpoint Agent
            </h3>
          </div>
          <span className="rounded border border-hairline bg-obsidian px-2 py-1 font-mono text-[10px] text-zinc-400">
            v{release?.version ?? '4.2.0'}
          </span>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          {/* Option 1: Windows .exe */}
          <div className="flex flex-col justify-between rounded-lg border border-hairline bg-obsidian/80 p-4 font-mono text-xs">
            <div>
              <div className="mb-1 text-[10px] tracking-wider text-zinc-400">
                OPTION 1 // WINDOWS STANDALONE (.EXE)
              </div>
              <p className="mb-3 text-[11px] leading-relaxed text-zinc-500">
                Double-click installer. Collects hardware specs &amp; SHA-256
                hashes only.
              </p>
            </div>
            <div>
              {release?.available ? (
                <>
                  <a
                    href={release.downloadUrl || '/api/agent/download/windows'}
                    download="cyber-enc-dec-agent.exe"
                    className="inline-flex w-full items-center justify-center rounded-md bg-[#FAFAFA] px-3 py-2 text-[11px] font-semibold text-obsidian transition-colors hover:bg-zinc-200"
                  >
                    Download Windows .exe (
                    {release.sizeBytes
                      ? `${(release.sizeBytes / 1024 / 1024).toFixed(1)} MB`
                      : 'win-x64'}
                    )
                  </a>
                  {release.sha256 && (
                    <div className="mt-2 truncate text-[10px] text-zinc-500">
                      SHA256: {release.sha256}
                    </div>
                  )}
                </>
              ) : (
                <div className="rounded border border-hairline bg-carbon px-3 py-2 text-[10px] text-zinc-400">
                  {release?.buildHint || 'Run npm run agent:build-exe'}
                </div>
              )}
            </div>
          </div>

          {/* Option 2: Terminal CLI */}
          <div className="flex flex-col justify-between rounded-lg border border-hairline bg-obsidian/80 p-4 font-mono text-xs">
            <div>
              <div className="mb-1 text-[10px] tracking-wider text-zinc-400">
                OPTION 2 // TERMINAL CLI (CMD / BASH)
              </div>
              <div className="mb-3 rounded border border-hairline bg-carbon p-2.5 text-[10px] break-all text-zinc-300">
                {cliSnippet}
              </div>
            </div>
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard.writeText(cliSnippet);
                setCopiedCli(true);
                window.setTimeout(() => setCopiedCli(false), 1600);
              }}
              className="w-full cursor-pointer rounded-md border border-hairline bg-carbon px-3 py-2 text-[11px] text-zinc-200 transition-colors hover:border-white/30"
            >
              {copiedCli ? '✓ Copied CLI Command' : 'Copy CLI Command'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
