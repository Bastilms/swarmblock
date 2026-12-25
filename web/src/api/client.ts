import type { AuthAdapter } from '../auth/adapter';

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string | undefined,
    public readonly protectedNets: string[] = [],
  ) {
    super(message ?? code);
    this.name = 'ApiError';
  }
}

export type Query = Record<string, string | number | boolean | undefined | null>;

export interface RequestOptions { query?: Query; body?: unknown }

export interface ApiClient {
  request<T = void>(method: string, path: string, opts?: RequestOptions): Promise<T>;
}

export interface ClientOptions {
  fetchImpl?: typeof fetch;
  onUnauthorized?: () => void;
  base?: string;
}

export function buildQuery(q?: Query): string {
  if (!q) return '';
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) {
    if (v !== undefined && v !== null && v !== '') p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : '';
}

export function createApiClient(auth: AuthAdapter, opts: ClientOptions = {}): ApiClient {
  const base = opts.base ?? '/api/v1';
  return {
    async request<T>(method: string, path: string, o: RequestOptions = {}): Promise<T> {
      const f = opts.fetchImpl ?? fetch;
      const headers: Record<string, string> = { Accept: 'application/json', ...auth.headers(method) };
      let body: string | undefined;
      if (o.body !== undefined) {
        headers['Content-Type'] = 'application/json';
        body = JSON.stringify(o.body);
      }
      let res: Response;
      try {
        res = await f(`${base}${path}${buildQuery(o.query)}`, {
          method,
          headers,
          body,
          credentials: auth.credentials,
          cache: 'no-store',
          referrerPolicy: 'no-referrer',
        });
      } catch {
        throw new ApiError(0, 'network', 'Master nicht erreichbar.');
      }
      if (res.ok) {
        if (res.status === 204) return undefined as T;
        const text = await res.text();
        return (text ? JSON.parse(text) : undefined) as T;
      }
      let code = 'error';
      let message: string | undefined;
      let prot: string[] = [];
      try {
        const j = (await res.json()) as { error?: string; message?: string; protected?: string[] };
        code = j.error ?? code;
        message = j.message;
        prot = j.protected ?? [];
      } catch {
        /* no JSON error body */
      }
      if (res.status === 401) opts.onUnauthorized?.();
      throw new ApiError(res.status, code, message, prot);
    },
  };
}

/** Understandable German error message. */
export function describeError(e: unknown): string {
  if (!(e instanceof ApiError)) return e instanceof Error ? e.message : 'Unbekannter Fehler.';
  const m = e.message !== e.code ? ` (${e.message})` : '';
  if (e.status === 403 && e.code === 'origin_not_allowed') {
    const origin = window.location.origin;
    return `Diese Adresse des Panels ist nicht in admin_allowed_origins in master.toml eingetragen. `
      + `Trage genau ${origin} ein und starte den Master neu.`;
  }
  switch (e.status) {
    case 0: return 'Master nicht erreichbar.';
    case 400: return `Ungültige Eingabe${m}.`;
    case 401: return 'Nicht angemeldet oder Token/Sitzung ungültig/abgelaufen.';
    case 403: return 'Keine Berechtigung: Rolle oder Geltungsbereich reicht für diese Aktion nicht aus.';
    case 404: return 'Nicht gefunden (oder ausserhalb des Geltungsbereichs).';
    case 409: return `Konflikt${m}.`;
    case 422:
      return e.code === 'target_protected'
        ? 'Ziel ist vollständig durch Allowlists geschützt.'
        : `Nicht verarbeitbar${m}.`;
    case 429: return 'Zu viele Anfragen (Rate-Limit). Bitte kurz warten und erneut versuchen.';
    default: return e.status >= 500 ? 'Interner Fehler des Masters.' : `Fehler ${e.status}${m}.`;
  }
}
