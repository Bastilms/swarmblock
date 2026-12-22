import { remainingLabel, fmtTimeFull, timeShare } from '../lib/format';

/**
 * Remaining time as text, with a 2px line for the share of the lifetime still left.
 * The exact expiry is in `title`.
 */
export function TimeLeft({ createdMs, expiresMs, now }: { createdMs: number; expiresMs: number; now: number }) {
  const share = timeShare(createdMs, expiresMs, now);
  return (
    <span className="time-left" title={fmtTimeFull(expiresMs)}>
      <span className="time-left-text">{remainingLabel(expiresMs, now)}</span>
      <progress className="time-line" value={share} max={1} aria-hidden="true" />
    </span>
  );
}
