import { describe, expect, it } from 'vitest';
import type { Me, Role } from '../api/types';
import { atLeast, canMaster, canZone, describeMe, scopeZone } from './permissions';

const me = (role: Role, scope: string): Me => ({ kind: 'session', name: 'u', role, scope, expires_at_ms: 0, idle_timeout_secs: 1800, csrf_token: 'c' });

describe('permissions', () => {
  it('Rollenreihenfolge', () => {
    expect(atLeast(me('viewer', 'master'), 'operator')).toBe(false);
    expect(atLeast(me('operator', 'master'), 'operator')).toBe(true);
    expect(atLeast(me('admin', 'zone:a'), 'operator')).toBe(true);
    expect(atLeast(undefined, 'viewer')).toBe(false);
    expect(atLeast({ ...me('admin', 'master'), role: 'root' as Role }, 'viewer')).toBe(false);
  });

  it('Geltungsbereich', () => {
    expect(canMaster(me('admin', 'master'), 'admin')).toBe(true);
    expect(canMaster(me('admin', 'zone:a'), 'viewer')).toBe(false);
    expect(canMaster(me('operator', 'master'), 'admin')).toBe(false);
    expect(canZone(me('operator', 'master'), 'a', 'operator')).toBe(true);
    expect(canZone(me('operator', 'zone:a'), 'a', 'operator')).toBe(true);
    expect(canZone(me('operator', 'zone:a'), 'b', 'operator')).toBe(false);
    expect(canZone(me('viewer', 'zone:a'), 'a', 'operator')).toBe(false);
    expect(canZone(me('admin', 'master'), null, 'viewer')).toBe(false);
    expect(scopeZone(me('viewer', 'zone:a'))).toBe('a');
    expect(scopeZone(me('viewer', 'master'))).toBeNull();
    expect(describeMe(me('viewer', 'zone:a'))).toBe('viewer@zone:a');
  });
});
