import { useState, type ReactNode } from 'react';
import { ApiError, describeError } from '../api/client';
import { localToMs } from '../lib/format';
import { useMe } from '../lib/queries';
import type { Me } from '../api/types';

export function ErrorView({ error }: { error: unknown }) {
  if (!error) return null;
  const prot = error instanceof ApiError ? error.protectedNets : [];
  return (
    <div className="alert error" role="alert">
      <strong>{describeError(error)}</strong>
      {prot.length > 0 && (
        <div>
          Geschuetzte Netze: <code>{prot.join(', ')}</code>
        </div>
      )}
    </div>
  );
}

export function Notice({ children, kind = 'info' }: { children: ReactNode; kind?: 'info' | 'warn' | 'ok' }) {
  return (
    <div className={`alert ${kind}`} role={kind === 'warn' ? 'alert' : 'status'}>
      {children}
    </div>
  );
}

export function Loading({ q }: { q: { isLoading: boolean; error: unknown } }) {
  if (q.isLoading) return <p className="muted">Laedt …</p>;
  return <ErrorView error={q.error} />;
}

/** Zweistufige Bestaetigung ohne Modal. */
export function ConfirmButton({
  label,
  confirmLabel = 'Ja, ausfuehren',
  onConfirm,
  danger,
  disabled,
}: {
  label: string;
  confirmLabel?: string;
  onConfirm: () => void;
  danger?: boolean;
  disabled?: boolean;
}) {
  const [asking, setAsking] = useState(false);
  if (!asking)
    return (
      <button type="button" className={danger ? 'danger' : ''} disabled={disabled} onClick={() => setAsking(true)}>
        {label}
      </button>
    );
  return (
    <span className="confirm" role="group" aria-label={`${label} bestaetigen`}>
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

/** Einmalig angezeigtes Geheimnis mit Kopieren-Button. */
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
    <div className="alert ok">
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
        Zurueck
      </button>
      <button type="button" onClick={onNext} disabled={!hasNext}>
        Weiter
      </button>
    </div>
  );
}

/** Dry-Run ein-/ausschalten, optional mit Ablauf. */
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
      <label>
        Ablauf (optional)
        <input type="datetime-local" value={until} onChange={(e) => { setUntil(e.target.value); setBad(false); }} />
      </label>
      <button type="button" disabled={pending} onClick={enable}>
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

/** Zeigt `children` nur, wenn der Aufrufer die Berechtigung hat (nur Anzeige; der Master prueft verbindlich). */
export function RequirePerm({ allowed, children }: { allowed: (me: Me) => boolean; children: ReactNode }) {
  const me = useMe();
  if (me.isLoading) return <p className="muted">Laedt …</p>;
  if (me.error) return <ErrorView error={me.error} />;
  if (!me.data || !allowed(me.data)) {
    return <Notice kind="warn">Fehlende Berechtigung: Rolle oder Geltungsbereich reicht fuer diese Seite nicht aus.</Notice>;
  }
  return <>{children}</>;
}
