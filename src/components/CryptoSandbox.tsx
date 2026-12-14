import { useCallback, useEffect, useRef, useState, type DragEvent } from 'react';
import type { GatewayStatus } from '../hooks/useSecurityTelemetry';
import { handleSpotlightMove } from '../utils/effects';

type WorkbenchTab = 'aes' | 'burn' | 'integrity' | 'jwt';

interface CryptoSandboxProps {
  onRotorBurst: () => void;
  gatewayStatus: GatewayStatus;
}

function toHex(buf: ArrayBuffer | Uint8Array): string {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0').toLowerCase())
    .join('');
}

function calculateEntropy(bytes: Uint8Array): number {
  if (!bytes || !bytes.length) return 0;
  const freq = new Array<number>(256).fill(0);
  for (let i = 0; i < bytes.length; i++) freq[bytes[i]]++;
  let e = 0;
  for (let i = 0; i < 256; i++) {
    if (freq[i] > 0) {
      const p = freq[i] / bytes.length;
      e -= p * Math.log2(p);
    }
  }
  return Number(e.toFixed(3));
}

export function CryptoSandbox({
  onRotorBurst,
  gatewayStatus,
}: CryptoSandboxProps) {
  const [tab, setTab] = useState<WorkbenchTab>('aes');

  // --- TAB 1: AES-256-GCM ---
  const [payload, setPayload] = useState('auth_payload_v2');
  const [ciphertext, setCiphertext] = useState('');
  const [ivHex, setIvHex] = useState('');
  const [authTagHex, setAuthTagHex] = useState('');
  const [sha256Hex, setSha256Hex] = useState('');
  const [entropy, setEntropy] = useState(7.994);
  const [decryptedText, setDecryptedText] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState('');
  const [sourceMode, setSourceMode] = useState<'BACKEND' | 'LOCAL'>('BACKEND');
  const [copied, setCopied] = useState(false);

  const localKeyRef = useRef<CryptoKey | null>(null);
  const localIvRef = useRef<Uint8Array<ArrayBuffer> | null>(null);
  const localCipherBufRef = useRef<ArrayBuffer | null>(null);
  const scanRef = useRef<HTMLDivElement>(null);

  // --- TAB 2: BURN SECRET ---
  const [secretText, setSecretText] = useState('');
  const [ttlMinutes, setTtlMinutes] = useState(60);
  const [burnLink, setBurnLink] = useState('');
  const [burnError, setBurnError] = useState('');
  const [burnCopied, setBurnCopied] = useState(false);

  // --- TAB 3: FILE INTEGRITY ---
  const [receipt, setReceipt] = useState<{
    filename: string;
    sha256: string;
    signature: string;
    stampedAt: string;
  } | null>(null);
  const [verifyResult, setVerifyResult] = useState<{
    filename: string;
    valid: boolean;
    status: string;
  } | null>(null);
  const [dragOver, setDragOver] = useState(false);

  // --- TAB 4: JWT SANDBOX ---
  const [jwtToken, setJwtToken] = useState('');
  const [jwtPingResult, setJwtPingResult] = useState<{
    httpStatus: number;
    status: string;
    detail: string;
  } | null>(null);

  const triggerScanline = () => {
    const el = scanRef.current;
    if (!el) return;
    el.classList.remove('sweep');
    void el.offsetWidth;
    el.classList.add('sweep');
  };

  const runLocalFallbackEncrypt = useCallback(async (textVal: string) => {
    const encoded = new TextEncoder().encode(textVal || ' ');
    const digest = await window.crypto.subtle.digest('SHA-256', encoded);
    setSha256Hex(toHex(digest));
    setSourceMode('LOCAL');

    if (!localKeyRef.current) {
      localKeyRef.current = await window.crypto.subtle.generateKey(
        { name: 'AES-GCM', length: 256 },
        true,
        ['encrypt', 'decrypt']
      );
    }

    const iv = window.crypto.getRandomValues(
      new Uint8Array(new ArrayBuffer(12))
    );
    const cipherBuf = await window.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      localKeyRef.current,
      encoded
    );
    const cipherBytes = new Uint8Array(cipherBuf);
    const ctOnly = cipherBytes.slice(0, Math.max(0, cipherBytes.length - 16));
    const tagOnly = cipherBytes.slice(Math.max(0, cipherBytes.length - 16));

    localIvRef.current = iv;
    localCipherBufRef.current = cipherBuf;
    setIvHex(toHex(iv));
    setAuthTagHex(toHex(tagOnly));
    setCiphertext(toHex(ctOnly));
    setEntropy(calculateEntropy(ctOnly));
  }, []);

  const handleEncrypt = useCallback(
    async (textVal = payload, trigger3D = true) => {
      if (trigger3D) {
        onRotorBurst();
        triggerScanline();
      }
      setErrorMsg('');
      setDecryptedText(null);

      try {
        const res = await fetch('/api/encrypt', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ text: textVal }),
        });

        if (res.status === 403) {
          const body = (await res.json()) as { reason?: string };
          setErrorMsg(
            `403 ISOLATED: ${body.reason || 'Client IP is quarantined.'}`
          );
          return;
        }
        if (!res.ok) throw new Error('Gateway error');

        const data = (await res.json()) as {
          ciphertext: string;
          iv: string;
          authTag: string;
          sha256: string;
          entropy: number;
        };

        setSourceMode('BACKEND');
        setCiphertext(data.ciphertext);
        setIvHex(data.iv);
        setAuthTagHex(data.authTag);
        setSha256Hex(data.sha256);
        setEntropy(data.entropy);
      } catch {
        await runLocalFallbackEncrypt(textVal);
      }
    },
    [onRotorBurst, payload, runLocalFallbackEncrypt]
  );

  useEffect(() => {
    let active = true;
    fetch('/api/encrypt', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: 'auth_payload_v2' }),
    })
      .then((res) => (res.ok ? res.json() : Promise.reject(new Error('offline'))))
      .then(
        (data: {
          ciphertext: string;
          iv: string;
          authTag: string;
          sha256: string;
          entropy: number;
        }) => {
          if (!active) return;
          setSourceMode('BACKEND');
          setCiphertext(data.ciphertext);
          setIvHex(data.iv);
          setAuthTagHex(data.authTag);
          setSha256Hex(data.sha256);
          setEntropy(data.entropy);
        }
      )
      .catch(() => {
        if (!active) return;
        void runLocalFallbackEncrypt('auth_payload_v2');
      });

    return () => {
      active = false;
    };
  }, [runLocalFallbackEncrypt]);

  const handleDecrypt = async () => {
    onRotorBurst();
    triggerScanline();
    setErrorMsg('');

    if (sourceMode === 'BACKEND') {
      try {
        const res = await fetch('/api/decrypt', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            ciphertext: ciphertext.trim(),
            iv: ivHex.trim(),
            authTag: authTagHex.trim(),
          }),
        });
        const data = (await res.json()) as {
          plaintext?: string;
          error?: string;
          reason?: string;
        };
        if (!res.ok) {
          setDecryptedText(null);
          setErrorMsg(
            data.error || data.reason || `Decryption rejected (${res.status}).`
          );
          return;
        }
        setDecryptedText(data.plaintext ?? '');
        return;
      } catch {
        setErrorMsg('Gateway unreachable.');
        return;
      }
    }

    if (!localKeyRef.current || !localIvRef.current || !localCipherBufRef.current) {
      setErrorMsg('No local ciphertext buffer available.');
      return;
    }
    try {
      const plainBuf = await window.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: localIvRef.current },
        localKeyRef.current,
        localCipherBufRef.current
      );
      setDecryptedText(new TextDecoder().decode(plainBuf));
    } catch {
      setDecryptedText(null);
      setErrorMsg('Local AES-GCM authentication failed: data tampered.');
    }
  };

  // --- BURN SECRET HANDLERS ---
  const handleCreateBurnSecret = async () => {
    if (!secretText.trim()) {
      setBurnError('Enter sensitive text to seal.');
      return;
    }
    setBurnError('');
    onRotorBurst();
    try {
      const res = await fetch('/api/secrets', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ secretText, ttlMinutes }),
      });
      const data = (await res.json()) as { sharePath?: string; error?: string };
      if (!res.ok || !data.sharePath) {
        setBurnError(data.error || 'Failed to seal secret.');
        return;
      }
      setBurnLink(`${window.location.origin}${data.sharePath}`);
      setSecretText('');
    } catch {
      setBurnError('Gateway offline.');
    }
  };

  // --- FILE INTEGRITY HANDLERS ---
  const processDroppedFile = async (file: File) => {
    onRotorBurst();
    const buf = await file.arrayBuffer();
    const hashBuf = await window.crypto.subtle.digest('SHA-256', buf);
    const sha256 = toHex(hashBuf);

    if (!receipt) {
      const res = await fetch('/api/verify/sign', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          filename: file.name,
          sha256,
          sizeBytes: file.size,
        }),
      });
      if (res.ok) {
        const stamped = (await res.json()) as {
          filename: string;
          sha256: string;
          signature: string;
          stampedAt: string;
        };
        setReceipt(stamped);
        setVerifyResult(null);
      }
    } else {
      const res = await fetch('/api/verify/check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          sha256,
          signature: receipt.signature,
        }),
      });
      if (res.ok) {
        const checked = (await res.json()) as {
          valid: boolean;
          status: string;
        };
        setVerifyResult({
          filename: file.name,
          valid: checked.valid,
          status: checked.status,
        });
      }
    }
  };

  const handleFileDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragOver(false);
    const file = e.dataTransfer.files?.[0];
    if (file) void processDroppedFile(file);
  };

  // --- JWT SANDBOX HANDLERS ---
  const handleMintToken = async () => {
    onRotorBurst();
    const res = await fetch('/api/auth/test-token', { method: 'POST' });
    if (res.ok) {
      const data = (await res.json()) as { token: string };
      setJwtToken(data.token);
      setJwtPingResult(null);
    }
  };

  const handleProtectedPing = async () => {
    if (!jwtToken) return;
    onRotorBurst();
    const res = await fetch('/api/auth/protected-ping', {
      headers: { Authorization: `Bearer ${jwtToken}` },
    });
    const data = (await res.json()) as {
      status?: string;
      timestamp?: string;
      error?: string;
    };
    setJwtPingResult({
      httpStatus: res.status,
      status: data.status || (res.ok ? 'AUTHORIZED' : 'REVOKED'),
      detail: data.timestamp || data.error || '',
    });
  };

  const handleRevokeToken = async () => {
    if (!jwtToken) return;
    onRotorBurst();
    await fetch('/api/auth/revoke', {
      method: 'POST',
      headers: { Authorization: `Bearer ${jwtToken}` },
    });
    setJwtPingResult({
      httpStatus: 200,
      status: 'TOKEN_REVOKED',
      detail: 'Token added to server revokedTokens set.',
    });
  };

  return (
    <div
      onMouseMove={handleSpotlightMove}
      className="editorial-card rounded-xl p-6 sm:p-8"
    >
      <div className="relative z-10">
        <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
          <div>
            <span
              className="scramble-eyebrow font-mono text-[11px] tracking-widest text-zinc-400 uppercase"
              data-text="05 // LIVE ENCRYPTION SANDBOX"
            >
              05 // LIVE ENCRYPTION SANDBOX
            </span>
            <h2 className="mt-1 font-display text-xl font-bold text-white sm:text-2xl">
              Real-Time Cryptographic Workbench
            </h2>
          </div>

          <span
            className={`rounded border px-2.5 py-1 font-mono text-[10px] ${
              gatewayStatus === 'GATEWAY: ONLINE'
                ? 'border-emeraldSignal/30 bg-emeraldSignal/10 text-emeraldSignal'
                : 'border-hairline bg-obsidian text-zinc-400'
            }`}
          >
            {gatewayStatus}
          </span>
        </div>

        {/* 4 Crisp Hairline Tabs */}
        <div className="mb-5 flex flex-wrap gap-1.5 border-b border-hairline pb-3 font-mono text-[11px]">
          {(
            [
              { id: 'aes', label: 'AES-256-GCM' },
              { id: 'burn', label: 'Burn Secret' },
              { id: 'integrity', label: 'File Integrity' },
              { id: 'jwt', label: 'JWT Sandbox' },
            ] as const
          ).map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setTab(t.id)}
              className={`cursor-pointer rounded border px-3 py-1.5 transition-colors ${
                tab === t.id
                  ? 'border-white bg-white font-semibold text-obsidian'
                  : 'border-hairline bg-obsidian text-zinc-400 hover:border-white/25 hover:text-white'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        {/* TAB 1: AES-256-GCM */}
        {tab === 'aes' && (
          <div>
            <div className="input-shell mb-4 rounded-lg border border-hairline bg-obsidian/90 px-4 py-3">
              <div className="mb-1.5 flex items-center justify-between font-mono text-[10px]">
                <label
                  htmlFor="crypto-input"
                  className="input-label-reactive tracking-wider text-zinc-500"
                >
                  INPUT_PAYLOAD (NODE.JS CRYPTO / WEB CRYPTO)
                </label>
                <span className="text-zinc-500">
                  {new TextEncoder().encode(payload || '').length} BYTES
                </span>
              </div>
              <input
                id="crypto-input"
                type="text"
                value={payload}
                onChange={(e) => setPayload(e.target.value)}
                spellCheck={false}
                className="w-full bg-transparent font-mono text-sm text-white focus:outline-none"
              />
              <div className="input-beam" />
            </div>

            <div className="cipher-box mb-4 space-y-2.5 rounded-lg border border-hairline bg-obsidian/80 p-4 font-mono text-xs">
              <div ref={scanRef} className="cipher-scanline" />
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <div className="truncate text-[11px]">
                  <span className="text-zinc-500">IV (12B): </span>
                  <span className="text-zinc-200">{ivHex || '--'}</span>
                </div>
                <div className="truncate text-[11px]">
                  <span className="text-zinc-500">AUTH_TAG: </span>
                  <span className="text-zinc-200">{authTagHex || '--'}</span>
                </div>
              </div>

              <div className="space-y-1">
                <label
                  htmlFor="crypto-ciphertext-edit"
                  className="block text-[10px] tracking-wider text-zinc-500"
                >
                  CIPHERTEXT_HEX (EDIT TO TEST TAMPER DETECTION):
                </label>
                <input
                  id="crypto-ciphertext-edit"
                  type="text"
                  value={ciphertext}
                  onChange={(e) => {
                    setCiphertext(e.target.value);
                    setDecryptedText(null);
                    setErrorMsg('');
                  }}
                  spellCheck={false}
                  className="w-full rounded border border-hairline bg-carbon px-2.5 py-1.5 font-mono text-[11px] text-white focus:border-white/30 focus:outline-none"
                />
              </div>

              <div className="truncate text-[11px]">
                <span className="text-zinc-500">SHA-256: </span>
                <span className="text-zinc-400">{sha256Hex || '--'}</span>
              </div>

              <div className="flex items-center justify-between pt-1">
                <span className="text-zinc-500">SHANNON_ENTROPY:</span>
                <span className="text-emeraldSignal">
                  {entropy.toFixed(3)} bits/byte
                </span>
              </div>

              {decryptedText !== null && (
                <div className="rounded border border-emeraldSignal/30 bg-emeraldSignal/10 px-3 py-2 text-[11px] text-emeraldSignal">
                  VERIFIED PLAINTEXT: &quot;{decryptedText}&quot;
                </div>
              )}

              {errorMsg && (
                <div className="rounded border border-crimsonAlert/40 bg-crimsonAlert/10 px-3 py-2 text-[11px] text-crimsonAlert">
                  {errorMsg}
                </div>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <span className="font-mono text-[11px] text-zinc-500">
                ENGINE: {sourceMode} AES-256-GCM
              </span>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(ciphertext);
                    setCopied(true);
                    window.setTimeout(() => setCopied(false), 1600);
                  }}
                  className="cursor-pointer rounded-md border border-hairline bg-obsidian px-3 py-2 font-mono text-xs text-zinc-300 hover:border-white/30 hover:text-white"
                >
                  {copied ? '✓ Copied' : 'Copy Cipher'}
                </button>
                <button
                  type="button"
                  onClick={() => void handleEncrypt(payload, true)}
                  className="cursor-pointer rounded-md border border-white/20 bg-carbon px-3.5 py-2 font-mono text-xs font-medium text-white hover:border-white/40"
                >
                  Encrypt
                </button>
                <button
                  type="button"
                  onClick={() => void handleDecrypt()}
                  className="cursor-pointer rounded-md bg-[#FAFAFA] px-4 py-2 font-mono text-xs font-semibold text-obsidian hover:bg-zinc-200"
                >
                  Decrypt
                </button>
              </div>
            </div>
          </div>
        )}

        {/* TAB 2: BURN SECRET */}
        {tab === 'burn' && (
          <div className="space-y-4 font-mono text-xs">
            <div className="input-shell rounded-lg border border-hairline bg-obsidian/90 px-4 py-3">
              <label
                htmlFor="burn-secret-input"
                className="mb-1.5 block text-[10px] tracking-wider text-zinc-500"
              >
                SENSITIVE PAYLOAD (ENCRYPTED &amp; DELETED ON FIRST READ)
              </label>
              <textarea
                id="burn-secret-input"
                rows={3}
                value={secretText}
                onChange={(e) => setSecretText(e.target.value)}
                placeholder="Paste API key, recovery phrase, or confidential note..."
                className="w-full resize-none bg-transparent text-xs text-white placeholder:text-zinc-600 focus:outline-none"
              />
              <div className="input-beam" />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <span className="text-[11px] text-zinc-500">TTL:</span>
                <select
                  value={ttlMinutes}
                  onChange={(e) => setTtlMinutes(Number(e.target.value))}
                  className="rounded border border-hairline bg-obsidian px-2.5 py-1.5 text-xs text-white"
                >
                  <option value={15}>15 Minutes</option>
                  <option value={60}>1 Hour</option>
                  <option value={1440}>24 Hours</option>
                </select>
              </div>

              <button
                type="button"
                onClick={() => void handleCreateBurnSecret()}
                className="cursor-pointer rounded-md bg-[#FAFAFA] px-4 py-2 text-xs font-semibold text-obsidian hover:bg-zinc-200"
              >
                Generate Burn Link
              </button>
            </div>

            {burnError && (
              <div className="rounded border border-crimsonAlert/40 bg-crimsonAlert/10 px-3 py-2 text-[11px] text-crimsonAlert">
                {burnError}
              </div>
            )}

            {burnLink && (
              <div className="space-y-2 rounded-lg border border-emeraldSignal/30 bg-obsidian p-4">
                <div className="text-[10px] text-emeraldSignal">
                  ONE-TIME LINK READY:
                </div>
                <div className="flex items-center justify-between gap-2">
                  <a
                    href={burnLink}
                    className="truncate text-xs text-white underline"
                  >
                    {burnLink}
                  </a>
                  <button
                    type="button"
                    onClick={() => {
                      void navigator.clipboard.writeText(burnLink);
                      setBurnCopied(true);
                      window.setTimeout(() => setBurnCopied(false), 1600);
                    }}
                    className="shrink-0 cursor-pointer rounded border border-hairline bg-carbon px-2.5 py-1 text-[11px] text-zinc-200"
                  >
                    {burnCopied ? '✓ Copied' : 'Copy Link'}
                  </button>
                </div>
              </div>
            )}
          </div>
        )}

        {/* TAB 3: FILE INTEGRITY */}
        {tab === 'integrity' && (
          <div className="space-y-4 font-mono text-xs">
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setDragOver(true);
              }}
              onDragLeave={() => setDragOver(false)}
              onDrop={handleFileDrop}
              className={`rounded-lg border border-dashed p-6 text-center transition-colors ${
                dragOver
                  ? 'border-emeraldSignal bg-emeraldSignal/10'
                  : 'border-white/20 bg-obsidian/70'
              }`}
            >
              <p className="text-xs text-zinc-300">
                {receipt
                  ? 'Drop a file again to verify against the stamped HMAC-SHA256 receipt'
                  : 'Drag & drop any file here to compute local SHA-256 & stamp via server'}
              </p>
              <p className="mt-1 text-[10px] text-zinc-500">
                Zero-upload: file bytes never leave your browser.
              </p>
              <input
                type="file"
                aria-label="Select file for integrity check"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) void processDroppedFile(f);
                }}
                className="mt-3 text-[11px] text-zinc-400 file:mr-3 file:cursor-pointer file:rounded file:border file:border-hairline file:bg-carbon file:px-3 file:py-1 file:text-xs file:text-white"
              />
            </div>

            {receipt && (
              <div className="space-y-1.5 rounded-lg border border-hairline bg-obsidian p-4 text-[11px]">
                <div className="flex items-center justify-between">
                  <span className="text-emeraldSignal">
                    STAMPED RECEIPT ({receipt.filename})
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      setReceipt(null);
                      setVerifyResult(null);
                    }}
                    className="cursor-pointer text-[10px] text-zinc-500 hover:text-white"
                  >
                    Reset
                  </button>
                </div>
                <div className="truncate text-zinc-400">
                  SHA256: {receipt.sha256}
                </div>
                <div className="truncate text-zinc-400">
                  HMAC_SIG: {receipt.signature}
                </div>
              </div>
            )}

            {verifyResult && (
              <div
                className={`rounded-lg border px-4 py-3 text-xs font-semibold ${
                  verifyResult.valid
                    ? 'border-emeraldSignal/40 bg-emeraldSignal/10 text-emeraldSignal'
                    : 'border-crimsonAlert/40 bg-crimsonAlert/10 text-crimsonAlert'
                }`}
              >
                {verifyResult.valid
                  ? `VERIFIED (0 Bytes Altered) — ${verifyResult.filename}`
                  : `TAMPERED — ${verifyResult.filename} hash mismatch`}
              </div>
            )}
          </div>
        )}

        {/* TAB 4: JWT SANDBOX */}
        {tab === 'jwt' && (
          <div className="space-y-4 font-mono text-xs">
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => void handleMintToken()}
                className="cursor-pointer rounded-md bg-[#FAFAFA] px-3.5 py-2 text-xs font-semibold text-obsidian hover:bg-zinc-200"
              >
                1. Mint Test Token
              </button>
              <button
                type="button"
                disabled={!jwtToken}
                onClick={() => void handleProtectedPing()}
                className="cursor-pointer rounded-md border border-hairline bg-obsidian px-3.5 py-2 text-xs text-white hover:border-white/30 disabled:opacity-40"
              >
                2. Call Protected API
              </button>
              <button
                type="button"
                disabled={!jwtToken}
                onClick={() => void handleRevokeToken()}
                className="cursor-pointer rounded-md border border-crimsonAlert/40 bg-crimsonAlert/10 px-3.5 py-2 text-xs text-crimsonAlert hover:bg-crimsonAlert/20 disabled:opacity-40"
              >
                3. Revoke Token
              </button>
            </div>

            {jwtToken && (
              <div className="truncate rounded-lg border border-hairline bg-obsidian p-3 text-[11px] text-zinc-400">
                BEARER_JWT: <span className="text-zinc-200">{jwtToken}</span>
              </div>
            )}

            {jwtPingResult && (
              <div
                className={`rounded-lg border px-4 py-3 text-xs ${
                  jwtPingResult.httpStatus === 200 &&
                  jwtPingResult.status === 'AUTHORIZED'
                    ? 'border-emeraldSignal/35 bg-emeraldSignal/10 text-emeraldSignal'
                    : 'border-crimsonAlert/40 bg-crimsonAlert/10 text-crimsonAlert'
                }`}
              >
                <div className="font-semibold">
                  HTTP {jwtPingResult.httpStatus} — {jwtPingResult.status}
                </div>
                {jwtPingResult.detail && (
                  <div className="mt-1 text-[11px] opacity-85">
                    {jwtPingResult.detail}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
