import { useState, type FormEvent } from 'react';
import { handleSpotlightMove } from '../utils/effects';

export function ReportRequestCard() {
  const [email, setEmail] = useState('');
  const [nodeLabel, setNodeLabel] = useState('');
  const [filterPhase, setFilterPhase] = useState('ALL');
  const [submitting, setSubmitting] = useState(false);
  const [statusMsg, setStatusMsg] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!email.trim() || !email.includes('@')) {
      setErrorMsg('Please enter a valid work email.');
      return;
    }

    setErrorMsg('');
    setStatusMsg('');
    setSubmitting(true);

    try {
      const res = await fetch('/api/reports/request', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: email.trim(),
          nodeLabel: nodeLabel.trim() || undefined,
          filterPhase,
        }),
      });
      const data = (await res.json()) as { id?: string; message?: string; error?: string };
      if (!res.ok) {
        setErrorMsg(data.error || 'Unable to submit report request.');
      } else {
        setStatusMsg(
          `Request queued (${data.id?.slice(0, 8) ?? 'PENDING'}) — SOC team notified in real time.`
        );
        setEmail('');
        setNodeLabel('');
      }
    } catch {
      setErrorMsg('Gateway offline.');
    }

    setSubmitting(false);
  };

  return (
    <div
      onMouseMove={handleSpotlightMove}
      className="editorial-card rounded-xl p-6"
    >
      <div className="relative z-10">
        <div className="mb-4 flex items-center justify-between">
          <div>
            <span className="font-mono text-[10px] tracking-widest text-emeraldSignal uppercase">
              CLIENT COMPLIANCE &amp; FORENSICS
            </span>
            <h3 className="mt-1 font-display text-lg font-bold text-white">
              Retrieve Security Log Report
            </h3>
          </div>
          <span className="rounded border border-hairline bg-obsidian px-2 py-1 font-mono text-[10px] text-zinc-400">
            SOC DISPATCH
          </span>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-3 font-mono text-xs">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="you@company.io"
              aria-label="Work email for log report"
              className="rounded border border-hairline bg-obsidian px-3 py-2 text-xs text-white placeholder:text-zinc-600 focus:border-white/30 focus:outline-none"
            />
            <input
              type="text"
              value={nodeLabel}
              onChange={(e) => setNodeLabel(e.target.value)}
              placeholder="Node label (optional)"
              aria-label="Node label"
              className="rounded border border-hairline bg-obsidian px-3 py-2 text-xs text-white placeholder:text-zinc-600 focus:border-white/30 focus:outline-none"
            />
            <select
              value={filterPhase}
              onChange={(e) => setFilterPhase(e.target.value)}
              aria-label="Attack phase filter"
              className="rounded border border-hairline bg-obsidian px-3 py-2 text-xs text-white focus:outline-none"
            >
              <option value="ALL">ALL ATTACK PHASES</option>
              <option value="RANSOMWARE_BURST">RANSOMWARE_BURST</option>
              <option value="TAMPER_EXECUTION">TAMPER_EXECUTION</option>
              <option value="RECON_EXPOSURE">RECON_EXPOSURE</option>
              <option value="RESOURCE_ANOMALY">RESOURCE_ANOMALY</option>
            </select>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="text-[11px] text-zinc-500">
              Routed directly to /soc Admin Reports queue for email delivery.
            </span>
            <button
              type="submit"
              disabled={submitting}
              className="cursor-pointer rounded-md bg-[#FAFAFA] px-4 py-2 text-xs font-semibold text-obsidian hover:bg-zinc-200 disabled:opacity-60"
            >
              {submitting ? 'Submitting...' : 'Request Log Report'}
            </button>
          </div>

          {statusMsg && (
            <div className="rounded border border-emeraldSignal/35 bg-emeraldSignal/10 px-3 py-2 text-[11px] text-emeraldSignal">
              {statusMsg}
            </div>
          )}
          {errorMsg && (
            <div className="rounded border border-crimsonAlert/40 bg-crimsonAlert/10 px-3 py-2 text-[11px] text-crimsonAlert">
              {errorMsg}
            </div>
          )}
        </form>
      </div>
    </div>
  );
}
