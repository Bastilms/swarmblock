// Role and scope check in the panel. Only for showing/hiding
// actions: the binding check is in the master (TECH_STACK 5.9).
import type { Me, Role } from '../api/types';

const RANK: Record<Role, number> = { viewer: 0, operator: 1, admin: 2 };

function rank(me: Me | undefined): number {
  return me ? (RANK[me.role] ?? -1) : -1;
}

/** Zone of a zone-bound caller, `null` for master-wide scope. */
export function scopeZone(me: Me | undefined): string | null {
  return me?.scope.startsWith('zone:') ? me.scope.slice('zone:'.length) : null;
}

/** Role from `min` on, regardless of the scope. */
export function atLeast(me: Me | undefined, min: Role): boolean {
  return rank(me) >= RANK[min];
}

/** Master-wide scope with minimum role. */
export function canMaster(me: Me | undefined, min: Role): boolean {
  return me?.scope === 'master' && atLeast(me, min);
}

/** Minimum role in the zone (master-wide or exactly this zone). */
export function canZone(me: Me | undefined, zone: string | null | undefined, min: Role): boolean {
  if (!me || !zone || !atLeast(me, min)) return false;
  return me.scope === 'master' || me.scope === `zone:${zone}`;
}

/** Label `role@scope`. */
export function describeMe(me: Me): string {
  return `${me.role}@${me.scope}`;
}
