import { useState } from 'react';
import { Link, useParams } from 'react-router-dom';

interface BurnSecretPageProps {
  onPurgePulse: () => void;
}

export function BurnSecretPage({ onPurgePulse }: BurnSecretPageProps) {
  const { id } = useParams<{ id: string }>();
  const [plaintext, setPlaintext] = useState<string | null>(null);
  const [destroyedAt, setDestroyedAt] = useState<string | null>(null);
  const [purged, setPurged] = useState(false);
  const [loading, setLoading] = useState(false);
  const [copied, setCopied] = useState(false);

  const handleDecryptAndDestroy = async () => {
    if (!id || loading) return;
    setLoading(true);
    try {
      const res = await fetch(`/api/secrets/${encodeURIComponent(id)}`);
      if (res.status === 410 || !res.ok) {
        setPurged(true);
        setLoading(false);
        return;
      }
      const data = (await res.json()) as {
        secretText: string;
        destroyedAt: string;
      };
      setPlaintext(data.secretText);
      setDestroyedAt(data.destroyedAt);
      onPurgePulse();
    } catch {
      setPurged(true);
    }
    setLoading(false);
  };

  const handleCopy = async () => {
    if (!plaintext) return;
    try {
      await navigator.clipboard.writeText(plaintext);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  };

  return (
    <main className="relative z-10 flex min-h-screen items-center justify-center px-4 pt-20 pb-12">
      <div className="editorial-card w-full max-w-xl rounded-xl p-6 sm:p-8">
        <div className="relative z-10">
          <div className="mb-4 flex items-center justify-between font-mono text-[11px] tracking-widest">
            <span className="text-emeraldSignal">
              BURN-AFTER-READING VAULT
            </span>
            <span className="text-zinc-500">AES-256-GCM // ONE-TIME</span>
          </div>

          <h1 className="mb-2 font-display text-2xl font-bold text-white">
            Zero-Trace Secret Retrieval
          </h1>
          <p className="mb-6 font-mono text-xs text-zinc-400">
            SECRET_ID: <span className="text-zinc-200">{id}</span>
          </p>

          {purged ? (
            <div className="space-y-4 rounded-lg border border-crimsonAlert/40 bg-crimsonAlert/10 p-5 font-mono">
              <div className="text-sm font-semibold text-crimsonAlert">
                410 — Secret Permanently Purged
              </div>
              <p className="text-xs leading-relaxed text-zinc-300">
                This cryptographic envelope has already been decrypted and
                atomically deleted from the vault, or its TTL expired.
              </p>
            </div>
          ) : plaintext !== null ? (
            <div className="space-y-4">
              <div className="rounded-lg border border-emeraldSignal/35 bg-obsidian p-4 font-mono text-xs">
                <div className="mb-2 text-[10px] tracking-wider text-emeraldSignal">
                  DECRYPTED_SECRET (PURGED FROM SERVER AT {destroyedAt}):
                </div>
                <pre className="whitespace-pre-wrap break-words text-sm text-white">
                  {plaintext}
                </pre>
              </div>
              <div className="flex items-center justify-between gap-3">
                <button
                  type="button"
                  onClick={() => void handleCopy()}
                  className="cursor-pointer rounded-md border border-hairline bg-obsidian px-4 py-2 font-mono text-xs text-zinc-200 hover:border-white/30"
                >
                  {copied ? '✓ Copied Secret' : 'Copy Secret'}
                </button>
                <span className="font-mono text-[11px] text-zinc-500">
                  Reloading will return 410 Purged
                </span>
              </div>
            </div>
          ) : (
            <div className="space-y-5">
              <div className="rounded-lg border border-hairline bg-obsidian p-4 font-mono text-xs text-zinc-400">
                Warning: Decrypting this secret executes an atomic delete on the
                Security Gateway. Once revealed, the ciphertext is permanently
                erased.
              </div>
              <button
                type="button"
                disabled={loading}
                onClick={() => void handleDecryptAndDestroy()}
                className="w-full cursor-pointer rounded-md bg-[#FAFAFA] px-5 py-3 font-mono text-xs font-semibold text-obsidian transition-colors hover:bg-zinc-200 disabled:opacity-60"
              >
                {loading
                  ? 'Decrypting & Purging...'
                  : 'Decrypt & Destroy Secret'}
              </button>
            </div>
          )}

          <div className="mt-6 border-t border-hairline pt-4">
            <Link
              to="/"
              className="font-mono text-xs text-zinc-400 hover:text-white"
            >
              ← Return to [CYBER ENC-DEC] Console
            </Link>
          </div>
        </div>
      </div>
    </main>
  );
}
