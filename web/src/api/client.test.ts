import { describe, expect, it, vi } from 'vitest';
import { ApiError, buildQuery, createApiClient, describeError } from './client';
import { MemoryTokenAdapter } from '../auth/adapter';

function authed() {
  const a = new MemoryTokenAdapter();
  a.login('swbt1.abc123');
  return a;
}
const json = (status: number, body?: unknown) =>
  new Response(body === undefined ? null : JSON.stringify(body), { status });

describe('api client', () => {
  it('sendet Bearer-Token, relative URL und Query', async () => {
    const f = vi.fn().mockResolvedValue(json(200, [{ zone_id: 'a' }]));
    const c = createApiClient(authed(), { fetchImpl: f });
    await c.request('GET', '/zones', { query: { x: 1, y: undefined, z: '' } });
    const [url, init] = f.mock.calls[0]!;
    expect(url).toBe('/api/v1/zones?x=1');
    expect(init.headers.Authorization).toBe('Bearer swbt1.abc123');
    expect(init.credentials).toBe('omit');
  });

  it('serialisiert JSON-Body und behandelt 204', async () => {
    const f = vi.fn().mockResolvedValue(json(204));
    const c = createApiClient(authed(), { fetchImpl: f });
    const r = await c.request('PUT', '/master/dry-run', { body: { enabled: true } });
    expect(r).toBeUndefined();
    const init = f.mock.calls[0]![1];
    expect(init.headers['Content-Type']).toBe('application/json');
    expect(init.body).toBe('{"enabled":true}');
  });

  it('liefert ApiError mit protected[] bei 422', async () => {
    const f = vi.fn().mockResolvedValue(json(422, { error: 'target_protected', message: 'x', protected: ['10.0.0.0/8'] }));
    const c = createApiClient(authed(), { fetchImpl: f });
    const err = await c.request('POST', '/zones/z/decisions/block', { body: {} }).catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(422);
    expect(err.protectedNets).toEqual(['10.0.0.0/8']);
    expect(describeError(err)).toMatch(/geschützt/);
  });

  it('ruft bei 401 onUnauthorized', async () => {
    const onUnauthorized = vi.fn();
    const f = vi.fn().mockResolvedValue(json(401, { error: 'unauthorized' }));
    const c = createApiClient(authed(), { fetchImpl: f, onUnauthorized });
    await expect(c.request('GET', '/zones')).rejects.toBeInstanceOf(ApiError);
    expect(onUnauthorized).toHaveBeenCalledOnce();
  });

  it('meldet Netzwerkfehler als status 0', async () => {
    const f = vi.fn().mockRejectedValue(new TypeError('fail'));
    const c = createApiClient(authed(), { fetchImpl: f });
    await expect(c.request('GET', '/zones')).rejects.toMatchObject({ status: 0 });
  });

  it('beschreibt 403/404/409/429 verstaendlich', () => {
    expect(describeError(new ApiError(403, 'forbidden', undefined))).toMatch(/Berechtigung/);
    expect(describeError(new ApiError(404, 'not_found', undefined))).toMatch(/Nicht gefunden/);
    expect(describeError(new ApiError(409, 'conflict', 'already exists'))).toMatch(/Konflikt/);
    expect(describeError(new ApiError(429, 'rate_limited', undefined))).toMatch(/Rate-Limit/);
  });

  it('nennt bei origin_not_allowed die Adresse und admin_allowed_origins', () => {
    const msg = describeError(new ApiError(403, 'origin_not_allowed', 'origin is not listed in admin_allowed_origins in master.toml'));
    expect(msg).toContain('admin_allowed_origins');
    expect(msg).toContain('master.toml');
    expect(msg).toContain(window.location.origin);
    expect(msg).not.toMatch(/Berechtigung/);
  });

  it('buildQuery kodiert Werte', () => {
    expect(buildQuery({ a: 'x y', b: false })).toBe('?a=x+y&b=false');
    expect(buildQuery()).toBe('');
  });
});
