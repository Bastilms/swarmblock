// Starting trust of a client approval (the binding check is done by the master).

export type StartTrustResult = { ok: true; value: number | undefined } | { ok: false; error: string };

/** `max_trust` of a zone policy, `undefined` if the policy does not carry a finite number. */
export function maxTrustOf(policy: Record<string, unknown> | undefined): number | undefined {
  const v = policy?.max_trust;
  return typeof v === 'number' && Number.isFinite(v) ? v : undefined;
}

/**
 * Parses the optional starting trust. Empty input means "no explicit trust" (`value`
 * undefined). Otherwise it must be a finite number greater than 0 and at most `maxTrust`.
 */
export function parseStartTrust(text: string, maxTrust: number | undefined): StartTrustResult {
  const t = text.trim();
  if (t === '') return { ok: true, value: undefined };
  const value = Number(t);
  if (!Number.isFinite(value) || value <= 0) return { ok: false, error: 'Bitte eine Zahl groesser als 0 eingeben.' };
  if (maxTrust === undefined) return { ok: false, error: 'Die Zonenrichtlinie ist noch nicht geladen.' };
  if (value > maxTrust) return { ok: false, error: `Hoechstens ${maxTrust} (max. Trust der Zone).` };
  return { ok: true, value };
}
