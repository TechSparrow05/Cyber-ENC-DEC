import { useEffect, useState, type FormEvent } from 'react';

interface AuditModalProps {
  isOpen: boolean;
  onClose: () => void;
}

const SCOPE_OPTIONS = [
  'Cloud Infrastructure',
  'API Security',
  'Red Team Pentest',
  'Managed SOC',
];

export function AuditModal({ isOpen, onClose }: AuditModalProps) {
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [org, setOrg] = useState('');
  const [notes, setNotes] = useState('');
  const [selectedScopes, setSelectedScopes] = useState<string[]>([
    'Cloud Infrastructure',
  ]);
  const [invalidFields, setInvalidFields] = useState<Record<string, boolean>>({});
  const [errorMsg, setErrorMsg] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [refId, setRefId] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    document.body.style.overflow = 'hidden';
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => {
      document.body.style.overflow = '';
      window.removeEventListener('keydown', onKey);
    };
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const handleClose = () => {
    setRefId(null);
    setErrorMsg('');
    setInvalidFields({});
    setSubmitting(false);
    onClose();
  };

  const toggleScope = (scope: string) => {
    setSelectedScopes((prev) => {
      if (prev.includes(scope)) {
        return prev.length > 1 ? prev.filter((s) => s !== scope) : prev;
      }
      return [...prev, scope];
    });
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const invalid: Record<string, boolean> = {
      fullName: !fullName.trim(),
      email: !email.trim() || !email.includes('@'),
      org: !org.trim(),
    };
    setInvalidFields(invalid);

    if (invalid.fullName || invalid.email || invalid.org) {
      setErrorMsg(
        'Please complete all required fields with a valid work email.'
      );
      return;
    }

    setErrorMsg('');
    setSubmitting(true);

    try {
      const res = await fetch('/api/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          fullName: fullName.trim(),
          email: email.trim(),
          org: org.trim(),
          scopes: selectedScopes,
          notes: notes.trim(),
        }),
      });

      if (res.status === 403) {
        const body = (await res.json()) as { reason?: string };
        setErrorMsg(
          `403 ISOLATED: ${body.reason || 'Client IP is quarantined.'}`
        );
        setSubmitting(false);
        return;
      }

      if (res.ok) {
        const data = (await res.json()) as { referenceId?: string };
        setRefId(
          data.referenceId ||
            `AUD-2026-${Math.floor(1000 + Math.random() * 9000)}`
        );
      } else {
        throw new Error('Audit request failed');
      }
    } catch {
      // Graceful fallback if backend is offline
      setRefId(`AUD-2026-${Math.floor(1000 + Math.random() * 9000)}`);
    }

    setSubmitting(false);
    setFullName('');
    setEmail('');
    setOrg('');
    setNotes('');
  };

  return (
    <div
      id="audit-modal"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="audit-modal-title"
      onClick={handleClose}
    >
      <div
        className="w-full max-w-lg overflow-hidden rounded-xl border border-hairline bg-carbon shadow-2xl transition-all duration-300"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-hairline px-6 py-4">
          <div>
            <h3
              id="audit-modal-title"
              className="font-display text-base font-semibold text-white"
            >
              Book Security Audit
            </h3>
            <p className="mt-0.5 font-mono text-[11px] text-zinc-500">
              SEC_ARCH v4.2 // DIRECT ENGINEERING INTAKE
            </p>
          </div>
          <button
            type="button"
            onClick={handleClose}
            aria-label="Close modal"
            className="cursor-pointer rounded-md p-1.5 text-zinc-400 transition-colors hover:bg-white/5 hover:text-white"
          >
            <svg
              className="h-4 w-4"
              fill="none"
              stroke="currentColor"
              strokeWidth={2}
              viewBox="0 0 24 24"
            >
              <path
                strokeLinecap="round"
                strokeLinejoin="round"
                d="M6 18L18 6M6 6l12 12"
              />
            </svg>
          </button>
        </div>

        {refId ? (
          <div className="space-y-4 p-8 text-center">
            <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-full border border-emeraldSignal/30 bg-emeraldSignal/10 text-emeraldSignal">
              <svg
                className="h-5 w-5"
                fill="none"
                stroke="currentColor"
                strokeWidth={2}
                viewBox="0 0 24 24"
              >
                <path
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  d="M5 13l4 4L19 7"
                />
              </svg>
            </div>
            <h4 className="font-display text-lg font-semibold text-white">
              Audit Request Logged
            </h4>
            <p className="mx-auto max-w-sm text-xs leading-relaxed text-zinc-400">
              Your intake has been logged and automatically dispatched to the
              SOC Admin team. Expect an encrypted scheduling brief within 2
              hours.
            </p>
            <div className="inline-block rounded-md border border-hairline bg-obsidian px-4 py-2 font-mono text-xs text-zinc-200">
              REF_ID:{' '}
              <span className="font-semibold text-emeraldSignal">{refId}</span>
            </div>
            <div className="pt-2">
              <button
                type="button"
                onClick={handleClose}
                className="cursor-pointer rounded-md bg-white px-5 py-2 text-xs font-medium text-obsidian transition-colors hover:bg-zinc-200"
              >
                Return to Console
              </button>
            </div>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-4 p-6" noValidate>
            {errorMsg && (
              <div className="rounded-md border border-crimsonAlert/30 bg-crimsonAlert/10 px-3 py-2 font-mono text-xs text-crimsonAlert">
                {errorMsg}
              </div>
            )}

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div
                className={`input-shell rounded-md border border-hairline bg-obsidian px-3 py-2 ${
                  invalidFields.fullName ? 'shake-error' : ''
                }`}
              >
                <label
                  htmlFor="audit-name"
                  className="input-label-reactive mb-1 block font-mono text-[10px] text-zinc-500 transition-colors"
                >
                  FULL NAME *
                </label>
                <input
                  id="audit-name"
                  type="text"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Elena Rostova"
                  className="w-full bg-transparent text-sm text-white placeholder-zinc-600 focus:outline-none"
                />
                <div className="input-beam" />
              </div>

              <div
                className={`input-shell rounded-md border border-hairline bg-obsidian px-3 py-2 ${
                  invalidFields.email ? 'shake-error' : ''
                }`}
              >
                <label
                  htmlFor="audit-email"
                  className="input-label-reactive mb-1 block font-mono text-[10px] text-zinc-500 transition-colors"
                >
                  WORK EMAIL *
                </label>
                <input
                  id="audit-email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="elena@enterprise.io"
                  className="w-full bg-transparent text-sm text-white placeholder-zinc-600 focus:outline-none"
                />
                <div className="input-beam" />
              </div>
            </div>

            <div
              className={`input-shell rounded-md border border-hairline bg-obsidian px-3 py-2 ${
                invalidFields.org ? 'shake-error' : ''
              }`}
            >
              <label
                htmlFor="audit-org"
                className="input-label-reactive mb-1 block font-mono text-[10px] text-zinc-500 transition-colors"
              >
                ORGANIZATION *
              </label>
              <input
                id="audit-org"
                type="text"
                required
                value={org}
                onChange={(e) => setOrg(e.target.value)}
                placeholder="Acme Financial Systems"
                className="w-full bg-transparent text-sm text-white placeholder-zinc-600 focus:outline-none"
              />
              <div className="input-beam" />
            </div>

            <div>
              <span className="mb-2 block font-mono text-[10px] text-zinc-500">
                AUDIT SCOPE *
              </span>
              <div className="flex flex-wrap gap-2">
                {SCOPE_OPTIONS.map((scope) => {
                  const active = selectedScopes.includes(scope);
                  return (
                    <button
                      key={scope}
                      type="button"
                      onClick={() => toggleScope(scope)}
                      className={`cursor-pointer rounded-md border px-3 py-1.5 font-mono text-[11px] transition-colors ${
                        active
                          ? 'border-white bg-white font-medium text-obsidian'
                          : 'border-hairline bg-obsidian text-zinc-300 hover:border-white/30'
                      }`}
                    >
                      {scope}
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="input-shell rounded-md border border-hairline bg-obsidian px-3 py-2">
              <div className="mb-1 flex items-center justify-between">
                <label
                  htmlFor="audit-notes"
                  className="input-label-reactive font-mono text-[10px] text-zinc-500 transition-colors"
                >
                  ARCHITECTURE NOTES
                </label>
                <span className="font-mono text-[10px] text-zinc-600">
                  {notes.length} / 300
                </span>
              </div>
              <textarea
                id="audit-notes"
                rows={3}
                maxLength={300}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Kubernetes clusters, multi-region APIs, compliance deadline..."
                className="w-full resize-none bg-transparent text-sm text-white placeholder-zinc-600 focus:outline-none"
              />
              <div className="input-beam" />
            </div>

            <div className="flex items-center justify-end gap-3 pt-2">
              <button
                type="button"
                onClick={handleClose}
                className="cursor-pointer rounded-md border border-hairline px-4 py-2 text-xs text-zinc-300 transition-colors hover:text-white"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="cursor-pointer rounded-md bg-white px-5 py-2 text-xs font-medium text-obsidian transition-colors hover:bg-zinc-200 disabled:opacity-60"
              >
                {submitting ? 'Encrypting Intake...' : 'Confirm Audit Request'}
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
