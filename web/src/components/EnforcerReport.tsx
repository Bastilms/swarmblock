import type { ClientView } from '../api/types';
import { caseKindLabel, counterRows, reportSummary } from '../lib/enforcer';
import { Time } from './common';

/**
 * Enforcer report of a client: a one-line summary, expandable to counters, state and the most
 * recent cases. Only shown to operators (the API sends no report to viewers).
 */
export function EnforcerCell({ client }: { client: ClientView }) {
  const r = client.enforcer_report;
  const scenarioVersion = client.scenario_version;
  return (
    <details>
      <summary>{reportSummary(r, client.enforcer_unreachable)}</summary>
      {!r && <div className="muted">Noch kein Bericht vom Enforcer.</div>}
      {r && (
        <div>
          <div className="muted">
            Bericht vom Client <Time ms={r.time_ms} />, beim Master empfangen <Time ms={r.received_at_ms} />
          </div>
          <div>
            Backend <code>{r.backend}</code> · Dry-Run {r.dry_run ? 'an' : 'aus'} · Listenversion {r.list_version} · Fallback{' '}
            {r.fallback ? 'ja' : 'nein'} · Liste abgelaufen {r.list_expired ? 'ja' : 'nein'}
          </div>
          {scenarioVersion != null && <div className="muted">Szenario-Paket Version {scenarioVersion}</div>}
          <div className="table-wrap"><table>
            <tbody>
              {counterRows(r.counters).map((row) => (
                <tr key={row.key}>
                  <td>{row.label}</td>
                  <td>{row.value}</td>
                </tr>
              ))}
            </tbody>
          </table></div>
          <h4>Letzte Fälle (älteste zuerst)</h4>
          {(r.cases ?? []).length === 0 ? (
            <div className="muted">Keine Fälle.</div>
          ) : (
            <div className="table-wrap"><table>
              <thead>
                <tr>
                  <th>Fall</th>
                  <th>Ziel</th>
                  <th>Entscheidung</th>
                  <th>Zeit</th>
                </tr>
              </thead>
              <tbody>
                {(r.cases ?? []).map((cs, i) => (
                  <tr key={`${cs.time_ms}-${cs.target}-${i}`}>
                    <td>{caseKindLabel(cs.kind)}</td>
                    <td><code>{cs.target}</code></td>
                    <td>{cs.decision_id ? <code>{cs.decision_id}</code> : '–'}</td>
                    <td><Time ms={cs.time_ms} /></td>
                  </tr>
                ))}
              </tbody>
            </table></div>
          )}
        </div>
      )}
    </details>
  );
}
