import { describe, expect, it, vi } from 'vitest';
import { CookieSessionAdapter, MemoryTokenAdapter, MultiAuthAdapter } from './adapter';

describe('MemoryTokenAdapter', () => {
  it('lehnt falsches Format ab', () => {
    const a = new MemoryTokenAdapter();
    expect(() => a.login('foo')).toThrow();
    expect(a.isAuthenticated()).toBe(false);
  });

  it('setzt Header, benachrichtigt und loescht beim Abmelden', () => {
    const a = new MemoryTokenAdapter();
    const l = vi.fn();
    a.subscribe(l);
    a.login('  swbt1.secret ');
    expect(a.headers()).toEqual({ Authorization: 'Bearer swbt1.secret' });
    a.logout();
    expect(a.headers()).toEqual({});
    expect(a.isAuthenticated()).toBe(false);
    expect(l).toHaveBeenCalledTimes(2);
  });

  it('persistiert nichts im Browser-Speicher', () => {
    const a = new MemoryTokenAdapter();
    a.login('swbt1.secret');
    expect(JSON.stringify({ ...localStorage })).not.toContain('swbt1');
    expect(JSON.stringify({ ...sessionStorage })).not.toContain('swbt1');
  });
});

const creds = { name: 'alice', password: 'pw', totp_code: '123456' };
const jsonRes = (status: number, body?: unknown) => new Response(body === undefined ? null : JSON.stringify(body), { status });

describe('CookieSessionAdapter', () => {
  it('speichert nur das CSRF-Token und setzt es bei schreibenden Methoden', async () => {
    const f = vi.fn().mockResolvedValue(jsonRes(200, { csrf_token: 'abc' }));
    const a = new CookieSessionAdapter(f as unknown as typeof fetch);
    await a.login(creds);
    expect(f.mock.calls[0]![0]).toBe('/api/v1/session/login');
    expect(f.mock.calls[0]![1].credentials).toBe('same-origin');
    expect(a.credentials).toBe('same-origin');
    expect(a.isAuthenticated()).toBe(true);
    for (const m of ['POST', 'PUT', 'DELETE', 'patch']) expect(a.headers(m)).toEqual({ 'X-CSRF-Token': 'abc' });
    for (const m of ['GET', 'HEAD', undefined]) expect(a.headers(m)).toEqual({});
    expect(JSON.stringify({ ...localStorage, ...sessionStorage })).not.toContain('abc');
  });

  it('meldet Fehler generisch und bleibt abgemeldet', async () => {
    for (const [status, re] of [[401, /ungueltig/], [403, /Origin/], [429, /Zu viele/]] as const) {
      const a = new CookieSessionAdapter(vi.fn().mockResolvedValue(jsonRes(status, { error: 'x' })) as unknown as typeof fetch);
      await expect(a.login(creds)).rejects.toThrow(re);
      expect(a.isAuthenticated()).toBe(false);
    }
    const down = new CookieSessionAdapter(vi.fn().mockRejectedValue(new TypeError('x')) as unknown as typeof fetch);
    await expect(down.login(creds)).rejects.toThrow(/nicht erreichbar/);
    await expect(new CookieSessionAdapter().login('token')).rejects.toThrow();
  });

  it('setzt eine bestehende Session per /me fort (nur Art session)', async () => {
    const ok = new CookieSessionAdapter(vi.fn().mockResolvedValue(jsonRes(200, { kind: 'session', csrf_token: 'c1' })) as unknown as typeof fetch);
    await ok.restore();
    expect(ok.isAuthenticated()).toBe(true);
    const token = new CookieSessionAdapter(vi.fn().mockResolvedValue(jsonRes(200, { kind: 'token', csrf_token: null })) as unknown as typeof fetch);
    await token.restore();
    expect(token.isAuthenticated()).toBe(false);
    const none = new CookieSessionAdapter(vi.fn().mockResolvedValue(jsonRes(401, {})) as unknown as typeof fetch);
    await none.restore();
    expect(none.isAuthenticated()).toBe(false);
  });

  it('Abmelden ruft den Logout-Endpunkt mit CSRF-Token und verwirft den Zustand', async () => {
    const f = vi.fn().mockResolvedValue(jsonRes(200, { csrf_token: 'abc' }));
    const a = new CookieSessionAdapter(f as unknown as typeof fetch);
    await a.login(creds);
    const l = vi.fn();
    a.subscribe(l);
    f.mockResolvedValue(jsonRes(204));
    a.logout();
    expect(a.isAuthenticated()).toBe(false);
    expect(l).toHaveBeenCalledOnce();
    const [url, init] = f.mock.calls[1]!;
    expect(url).toBe('/api/v1/session/logout');
    expect(init.method).toBe('POST');
    expect(init.headers).toEqual({ 'X-CSRF-Token': 'abc' });
  });
});

describe('MultiAuthAdapter', () => {
  it('waehlt je nach Eingabe Token oder Session und sendet nie beides', async () => {
    const f = vi.fn().mockResolvedValue(jsonRes(200, { csrf_token: 'abc' }));
    const m = new MultiAuthAdapter(new MemoryTokenAdapter(), new CookieSessionAdapter(f as unknown as typeof fetch));
    expect(m.isAuthenticated()).toBe(false);
    m.login('swbt1.tok');
    expect(m.headers('POST')).toEqual({ Authorization: 'Bearer swbt1.tok' });
    expect(m.credentials).toBe('omit');
    m.logout();
    await m.login(creds);
    expect(m.headers('POST')).toEqual({ 'X-CSRF-Token': 'abc' });
    expect(m.credentials).toBe('same-origin');
    expect(m.isAuthenticated()).toBe(true);
  });
});
