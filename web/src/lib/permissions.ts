// Rollen- und Geltungsbereichspruefung im Panel. Nur zum Ein-/Ausblenden von
// Aktionen: die verbindliche Pruefung liegt im Master (TECH_STACK 5.9).
import type { Me, Role } from '../api/types';

const RANK: Record<Role, number> = { viewer: 0, operator: 1, admin: 2 };

function rank(me: Me | undefined): number {
  return me ? (RANK[me.role] ?? -1) : -1;
}

/** Zone eines zonengebundenen Aufrufers, `null` bei master-weitem Geltungsbereich. */
export function scopeZone(me: Me | undefined): string | null {
  return me?.scope.startsWith('zone:') ? me.scope.slice('zone:'.length) : null;
}

/** Rolle ab `min`, unabhaengig vom Geltungsbereich. */
export function atLeast(me: Me | undefined, min: Role): boolean {
  return rank(me) >= RANK[min];
}

/** Master-weiter Geltungsbereich mit Mindestrolle. */
export function canMaster(me: Me | undefined, min: Role): boolean {
  return me?.scope === 'master' && atLeast(me, min);
}

/** Mindestrolle in der Zone (master-weit oder genau diese Zone). */
export function canZone(me: Me | undefined, zone: string | null | undefined, min: Role): boolean {
  if (!me || !zone || !atLeast(me, min)) return false;
  return me.scope === 'master' || me.scope === `zone:${zone}`;
}

/** Beschriftung `rolle@scope`. */
export function describeMe(me: Me): string {
  return `${me.role}@${me.scope}`;
}
