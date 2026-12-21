import { NavLink, Outlet } from 'react-router-dom';
import { useAuth } from '../auth/AuthProvider';
import { useMe } from '../lib/queries';
import { atLeast, canMaster, describeMe } from '../lib/permissions';
import type { Me } from '../api/types';

const NAV: [string, string, (me: Me) => boolean][] = [
  ['/', 'Dashboard', () => true],
  ['/zones', 'Zonen', () => true],
  ['/clients', 'Clients', () => true],
  ['/enrollment', 'Enrollment', (me) => atLeast(me, 'operator')],
  ['/decisions', 'Decisions', () => true],
  ['/allowlists', 'Allowlists', (me) => atLeast(me, 'operator')],
  ['/peers', 'Peers', (me) => canMaster(me, 'viewer')],
  ['/community', 'Community', (me) => canMaster(me, 'viewer')],
  ['/access', 'Access-Accounts', (me) => canMaster(me, 'viewer')],
  ['/api-tokens', 'API-Tokens', (me) => canMaster(me, 'admin')],
  ['/users', 'Benutzer', (me) => canMaster(me, 'admin')],
  ['/audit', 'Audit', (me) => atLeast(me, 'admin')],
  ['/dry-run', 'Master-Dry-Run', (me) => canMaster(me, 'viewer')],
];

export function Layout() {
  const { adapter } = useAuth();
  const me = useMe();
  return (
    <div className="shell">
      <aside>
        <h1>swarmblock</h1>
        {me.data && (
          <p className="muted who" data-testid="who">
            {me.data.name} ({describeMe(me.data)})
          </p>
        )}
        <nav aria-label="Hauptnavigation">
          {NAV.filter(([, , show]) => !me.data || show(me.data)).map(([to, label]) => (
            <NavLink key={to} to={to} end={to === '/'}>
              {label}
            </NavLink>
          ))}
        </nav>
        <button type="button" className="logout" onClick={() => adapter.logout()}>
          Abmelden
        </button>
      </aside>
      <main>
        <Outlet />
      </main>
    </div>
  );
}
