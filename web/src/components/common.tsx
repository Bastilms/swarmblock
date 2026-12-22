import { useState, type ReactNode } from 'react';
import { ApiError, describeError } from '../api/client';
import { fmtTime, fmtTimeFull, localToMs } from '../lib/format';
import { useMe } from '../lib/queries';
import type { Me } from '../api/types';

export function PageHeader({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <header className="page-head">
      <h1>{title}</h1>
      {children && <div className="page-tools">{children}</div>}
    </header>
  );
}

/** Date and time; the exact value with seconds is in `title`. */
export function Time({ ms }: { ms: number | null | undefined }) {
  return <time title={ms == null ? undefined : fmtTimeFull(ms)}>{fmtTime(ms)}</time>;
}

export function ErrorView({ error }: { error: unknown }) {
  if (!error) return null;
  const prot = error instanceof ApiError ? error.protectedNets : [];
  return (
    <div className="notice error" role="alert">
      <strong>{describeError(error)}</strong>
      {prot.length > 0 && (
        <div>
          Geschützte Netze: <code>{prot.join(', ')}</code>
        </div>
      )}
    </div>
  );
}

export function Notice({ children, kind = 'info' }: { children: ReactNode; kind?: 'info' | 'warn' | 'ok' }) {
  return (
    <div className={`notice ${kind}`} role={kind === 'warn' ? 'alert' : 'status'}>
      {children}
    </div>
  );
}

export function Loading({ q }: { q: { isLoading: boolean; error: unknown } }) {
  if (q.isLoading) return <p className="muted">Lädt …</p>;
  return <ErrorView error={q.error} />;
}

/** Two-step confirmation without modal. */
export function ConfirmButton({
  label,
  confirmLabel = 'Ja, ausführen',
  onConfirm,
  danger,
  disabled,
  className,
}: {
  label: string;
  confirmLabel?: string;
  onConfirm: () => void;
  danger?: boolean;
  disabled?: boolean;
  className?: string;
}) {
  const [asking, setAsking] = useState(false);
  if (!asking)
    return (
      <button type="button" className={[danger && 'danger', className].filter(Boolean).join(' ')} disabled={disabled} onClick={() => setAsking(true)}>
        {label}
      </button>
    );
  return (
    <span className="confirm" role="group" aria-label={`${label} bestätigen`}>
      <button
        type="button"
        className="danger"
        onClick={() => {
          setAsking(false);
          onConfirm();
        }}
      >
        {confirmLabel}
      </button>
      <button type="button" onClick={() => setAsking(false)}>
        Abbrechen
      </button>
    </span>
  );
}

/** Secret shown once, with a copy button. */
export function SecretOnce({ label, value, onDismiss }: { label: string; value: string; onDismiss: () => void }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };
  return (
    <div className="notice ok">
      <strong>{label}</strong> – wird nur jetzt angezeigt und kann nicht erneut abgerufen werden.
      <div className="secret">
        <input readOnly value={value} aria-label={label} onFocus={(e) => e.currentTarget.select()} />
        <button type="button" onClick={copy}>
          {copied ? 'Kopiert' : 'Kopieren'}
        </button>
        <button type="button" onClick={onDismiss}>
          Ausblenden
        </button>
      </div>
    </div>
  );
}

export function Pager({
  onPrev,
  onNext,
  hasPrev,
  hasNext,
}: {
  onPrev: () => void;
  onNext: () => void;
  hasPrev: boolean;
  hasNext: boolean;
}) {
  return (
    <div className="pager">
      <button type="button" onClick={onPrev} disabled={!hasPrev}>
        Zurück
      </button>
      <button type="button" onClick={onNext} disabled={!hasNext}>
        Weiter
      </button>
    </div>
  );
}

/** Switch dry run on/off, optionally with an expiry. */
export function DryRunForm({
  current,
  onSubmit,
  pending,
}: {
  current?: boolean;
  onSubmit: (enabled: boolean, untilMs?: number) => void;
  pending?: boolean;
}) {
  const [until, setUntil] = useState('');
  const ms = localToMs(until);
  const [bad, setBad] = useState(false);
  const enable = () => {
    if (until !== '' && (ms === null || ms <= Date.now())) return setBad(true);
    setBad(false);
    onSubmit(true, ms ?? undefined);
  };
  return (
    <div className="inline-form">
      <label className="field">
        <span>Ablauf (optional)</span>
        <input
          type="datetime-local"
          value={until}
          onChange={(e) => {
            setUntil(e.target.value);
            setBad(false);
          }}
        />
      </label>
      <button type="button" className="primary" disabled={pending} onClick={enable}>
        Dry-Run einschalten
      </button>
      <button type="button" disabled={pending || current === false} onClick={() => onSubmit(false)}>
        Ausschalten
      </button>
      {bad && <span className="field-error">Ablauf muss in der Zukunft liegen.</span>}
    </div>
  );
}

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
    </label>
  );
}

/** Shows `children` only if the caller has the permission (display only; the master performs the
/** binding check). */
export function RequirePerm({ allowed, children }: { allowed: (me: Me) => boolean; children: ReactNode }) {
  const me = useMe();
  if (me.isLoading) return <p className="muted">Lädt …</p>;
  if (me.error) return <ErrorView error={me.error} />;
  if (!me.data || !allowed(me.data)) {
    return <Notice kind="warn">Fehlende Berechtigung: Rolle oder Geltungsbereich reicht für diese Seite nicht aus.</Notice>;
  }
  return <>{children}</>;
}
