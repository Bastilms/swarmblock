// Auth-Adapter: kapselt, wie Requests authentifiziert werden.
//  - MemoryTokenAdapter: API-Token (Bearer) nur im Speicher.
//  - CookieSessionAdapter: Browser-Session (HttpOnly-Cookie, TECH_STACK 5.9). Das Cookie
//    ist fuer JavaScript unsichtbar; schreibende Requests tragen `X-CSRF-Token`.
//  - MultiAuthAdapter: Login per Token oder per Benutzer (Passwort + TOTP).

export interface SessionCredentials {
  name: string;
  password: string;
  totp_code: string;
}

/** Token (String) oder Benutzer-Anmeldedaten. */
export type LoginInput = string | SessionCredentials;

export interface AuthAdapter {
  readonly kind: string;
  /** Wird fuer jeden Request abgefragt (mit der HTTP-Methode, fuer den CSRF-Header). */
  headers(method?: string): Record<string, string>;
  readonly credentials: RequestCredentials;
  isAuthenticated(): boolean;
  login(input: LoginInput): void | Promise<void>;
  /** Setzt eine bestehende Cookie-Session nach dem Neuladen fort (falls vorhanden). */
  restore?(): Promise<void>;
  logout(): void;
  subscribe(listener: () => void): () => void;
}

const TOKEN_FORMAT = /^swbt1\.\S+$/;

export function isPlausibleToken(token: string): boolean {
  return TOKEN_FORMAT.test(token.trim());
}

abstract class Emitter {
  private listeners = new Set<() => void>();

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  protected emit(): void {
    this.listeners.forEach((l) => l());
  }
}

/** Bearer-Token ausschliesslich im Speicher (nie localStorage/Cookie). */
export class MemoryTokenAdapter extends Emitter implements AuthAdapter {
  readonly kind = 'bearer-memory';
  readonly credentials: RequestCredentials = 'omit';
  private token: string | null = null;

  headers(): Record<string, string> {
    return this.token ? { Authorization: `Bearer ${this.token}` } : {};
  }

  isAuthenticated(): boolean {
    return this.token !== null;
  }

  login(input: LoginInput): void {
    if (typeof input !== 'string') throw new Error('Erwartet ein API-Token.');
    const t = input.trim();
    if (!isPlausibleToken(t)) {
      throw new Error('Ungueltiges Token-Format (erwartet swbt1.…).');
    }
    this.token = t;
    this.emit();
  }

  logout(): void {
    this.token = null;
    this.emit();
  }
}

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

function loginError(status: number): Error {
  switch (status) {
    case 401: return new Error('Anmeldung fehlgeschlagen: Benutzer, Passwort oder TOTP-Code ungueltig.');
    case 403: return new Error('Anmeldung nicht erlaubt: Origin des Panels ist nicht in admin_allowed_origins eingetragen.');
    case 429: return new Error('Zu viele Anmeldeversuche. Bitte einige Minuten warten.');
    case 0: return new Error('Master nicht erreichbar.');
    default: return new Error(`Anmeldung fehlgeschlagen (HTTP ${status}).`);
  }
}

/** Cookie-Session: Das Session-Cookie setzt der Master (HttpOnly); hier liegt nur das CSRF-Token im Speicher. */
export class CookieSessionAdapter extends Emitter implements AuthAdapter {
  readonly kind = 'cookie-session';
  readonly credentials: RequestCredentials = 'same-origin';
  private csrf: string | null = null;

  constructor(private readonly fetchImpl?: typeof fetch, private readonly base = '/api/v1') {
    super();
  }

  private f(): typeof fetch {
    return this.fetchImpl ?? fetch;
  }

  headers(method = 'GET'): Record<string, string> {
    return this.csrf && !SAFE_METHODS.has(method.toUpperCase()) ? { 'X-CSRF-Token': this.csrf } : {};
  }

  isAuthenticated(): boolean {
    return this.csrf !== null;
  }

  async login(input: LoginInput): Promise<void> {
    if (typeof input === 'string') throw new Error('Erwartet Benutzername, Passwort und TOTP-Code.');
    let res: Response;
    try {
      res = await this.f()(`${this.base}/session/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify(input),
        credentials: this.credentials,
        cache: 'no-store',
        referrerPolicy: 'no-referrer',
      });
    } catch {
      throw loginError(0);
    }
    if (!res.ok) throw loginError(res.status);
    const body = (await res.json()) as { csrf_token?: unknown };
    if (typeof body.csrf_token !== 'string' || !body.csrf_token) throw loginError(500);
    this.csrf = body.csrf_token;
    this.emit();
  }

  async restore(): Promise<void> {
    try {
      const res = await this.f()(`${this.base}/me`, {
        credentials: this.credentials,
        headers: { Accept: 'application/json' },
        cache: 'no-store',
      });
      if (!res.ok) return;
      const me = (await res.json()) as { kind?: unknown; csrf_token?: unknown };
      if (me.kind === 'session' && typeof me.csrf_token === 'string' && me.csrf_token) {
        this.csrf = me.csrf_token;
        this.emit();
      }
    } catch {
      /* keine Session */
    }
  }

  logout(): void {
    const csrf = this.csrf;
    if (csrf === null) return;
    this.csrf = null;
    this.emit();
    this.f()(`${this.base}/session/logout`, {
      method: 'POST',
      headers: { 'X-CSRF-Token': csrf },
      credentials: this.credentials,
      cache: 'no-store',
    }).catch(() => undefined);
  }
}

/** Login per API-Token oder per Benutzer; verwendet, was gerade angemeldet ist. */
export class MultiAuthAdapter implements AuthAdapter {
  readonly kind = 'multi';

  constructor(
    private readonly token: MemoryTokenAdapter = new MemoryTokenAdapter(),
    private readonly session: CookieSessionAdapter = new CookieSessionAdapter(),
  ) {}

  private active(): AuthAdapter | null {
    if (this.session.isAuthenticated()) return this.session;
    if (this.token.isAuthenticated()) return this.token;
    return null;
  }

  get credentials(): RequestCredentials {
    return this.active()?.credentials ?? 'same-origin';
  }

  headers(method?: string): Record<string, string> {
    return this.active()?.headers(method) ?? {};
  }

  isAuthenticated(): boolean {
    return this.active() !== null;
  }

  login(input: LoginInput): void | Promise<void> {
    return typeof input === 'string' ? this.token.login(input) : this.session.login(input);
  }

  restore(): Promise<void> {
    return this.session.restore();
  }

  logout(): void {
    this.token.logout();
    this.session.logout();
  }

  subscribe = (listener: () => void): (() => void) => {
    const offs = [this.token.subscribe(listener), this.session.subscribe(listener)];
    return () => offs.forEach((off) => off());
  };
}
