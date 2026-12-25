import { useState } from 'react';
import { NavLink, Outlet } from 'react-router-dom';
import { useAuth } from '../auth/AuthProvider';
import { useMe } from '../lib/queries';
import { atLeast, canMaster, describeMe } from '../lib/permissions';
import type { Me } from '../api/types';

type Entry = [string, string, (me: Me) => boolean];

/** Quiet groups; a group whose entries are all hidden by permissions is not shown. */
const GROUPS: [string | null, Entry[]][] = [
  [null, [['/', 'Übersicht', () => true]]],
  [
    'Betrieb',
    [
      ['/zones', 'Zonen', () => true],
      ['/clients', 'Clients', () => true],
      ['/enrollment', 'Enrollment', (me) => atLeast(me, 'operator')],
      ['/decisions', 'Decisions', () => true],
      ['/allowlists', 'Allowlists', (me) => atLeast(me, 'operator')],
      ['/scenarios', 'Szenarien', (me) => canMaster(me, 'viewer')],
    ],
  ],
  [
    'Verbund',
    [
      ['/peers', 'Peers', (me) => canMaster(me, 'viewer')],
      ['/community', 'Community', (me) => canMaster(me, 'viewer')],
      ['/access', 'Access-Accounts', (me) => canMaster(me, 'viewer')],
    ],
  ],
  [
    'Verwaltung',
    [
      ['/api-tokens', 'API-Tokens', (me) => canMaster(me, 'admin')],
      ['/users', 'Benutzer', (me) => canMaster(me, 'admin')],
      ['/audit', 'Audit', (me) => atLeast(me, 'admin')],
      ['/dry-run', 'Master-Dry-Run', (me) => canMaster(me, 'viewer')],
    ],
  ],
];

export function Layout() {
  const { adapter } = useAuth();
  const me = useMe();
  const [open, setOpen] = useState(false);
  return (
    <div className="shell">
      <aside className={`side${open ? ' open' : ''}`}>
        <div className="side-bar">
          <span className="wordmark">swarmblock</span>
          <button type="button" className="nav-toggle" aria-expanded={open} aria-controls="side-body" onClick={() => setOpen(!open)}>
            Menü
          </button>
        </div>
        <div className="side-body" id="side-body">
          <nav aria-label="Hauptnavigation" className="side-nav">
            {GROUPS.map(([label, entries]) => {
              const shown = entries.filter(([, , show]) => !me.data || show(me.data));
              if (shown.length === 0) return null;
              return (
                <div className="nav-group" key={label ?? 'start'}>
                  {label && <span className="nav-group-label">{label}</span>}
                  {shown.map(([to, text]) => (
                    <NavLink key={to} to={to} end={to === '/'} onClick={() => setOpen(false)}>
                      {text}
                    </NavLink>
                  ))}
                </div>
              );
            })}
          </nav>
          <div className="side-foot">
            {me.data && (
              <p className="who" data-testid="who">
                {me.data.name} ({describeMe(me.data)})
              </p>
            )}
            <button type="button" onClick={() => adapter.logout()}>
              Abmelden
            </button>
          </div>
        </div>
      </aside>
      <main className="content">
        <div className="content-inner">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
