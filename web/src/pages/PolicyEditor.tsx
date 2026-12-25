import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useApi } from '../api/ApiProvider';
import { ErrorView, Loading, Notice } from '../components/common';
import { PEER_FIELDS, TOP_FIELDS, TRUST_FIELDS, validatePolicy, type NumField, type Obj } from '../lib/policy';

const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);

function NumInputs({ fields, value, onChange, prefix }: { fields: NumField[]; value: Obj; onChange: (k: string, v: number) => void; prefix: string }) {
  return (
    <div className="grid">
      {fields.map((f) => (
        <label key={f.key} className="field">
          <span>{f.label}</span>
          <input
            type="number"
            step={f.int ? 1 : 'any'}
            aria-label={`${prefix}${f.key}`}
            value={typeof value[f.key] === 'number' ? (value[f.key] as number) : ''}
            onChange={(e) => onChange(f.key, e.target.value === '' ? NaN : Number(e.target.value))}
          />
        </label>
      ))}
    </div>
  );
}

function Editor({ zone, initial }: { zone: string; initial: Obj }) {
  const api = useApi();
  const qc = useQueryClient();
  const [policy, setPolicy] = useState<Obj>(initial);
  const [tab, setTab] = useState<'form' | 'json'>('form');
  const [jsonText, setJsonText] = useState('');
  const [jsonErr, setJsonErr] = useState<string | null>(null);
  const errs = validatePolicy(policy);
  const save = useMutation({
    mutationFn: () => api.putPolicy(zone, policy),
    onSuccess: (p) => {
      setPolicy(p);
      setJsonText(JSON.stringify(p, null, 2)); // the text shows what the master saved
      return qc.invalidateQueries({ queryKey: ['policy', zone] });
    },
  });
  const set = (path: string[], v: unknown) =>
    setPolicy((p) => {
      const n: Obj = { ...p };
      if (path.length === 1) n[path[0]!] = v;
      else n[path[0]!] = { ...(isObj(p[path[0]!]) ? (p[path[0]!] as Obj) : {}), [path[1]!]: v };
      return n;
    });
  const tiers: unknown[] = Array.isArray(policy.k_tiers) ? policy.k_tiers : [];
  // A step as the master holds it: {min_clients, k}. Shows '' while a value is missing or wrong.
  const tierVal = (t: unknown, key: 'min_clients' | 'k') => (isObj(t) && typeof t[key] === 'number' ? t[key] : '');
  const setTier = (i: number, key: 'min_clients' | 'k', v: number) =>
    set(['k_tiers'], tiers.map((x, j) => (j === i ? { ...(isObj(x) ? x : {}), [key]: v } : x)));
  const scenarios = isObj(policy.scenarios) ? (policy.scenarios as Record<string, Obj>) : {};
  const trust = isObj(policy.trust) ? policy.trust : {};
  const peer = isObj(policy.peer) ? policy.peer : {};
  const setScenario = (name: string, k: string, v: unknown) => set(['scenarios'], { ...scenarios, [name]: { ...scenarios[name], [k]: v } });

  // Text on the JSON tab that is not applied yet. Saving refuses it, and leaving the tab keeps it.
  const jsonDirty = tab === 'json' && jsonText !== JSON.stringify(policy, null, 2);
  const switchTab = (t: 'form' | 'json') => {
    if (tab === 'json' && jsonDirty) return;
    if (t === 'json') setJsonText(JSON.stringify(policy, null, 2));
    setTab(t);
  };
  const applyJson = () => {
    try {
      const v: unknown = JSON.parse(jsonText);
      if (!isObj(v)) throw new Error('Policy muss ein JSON-Objekt sein');
      setPolicy(v);
      setJsonErr(null);
      setTab('form');
    } catch (e) {
      setJsonErr(e instanceof Error ? e.message : 'Ungültiges JSON');
    }
  };

  return (
    <div>
      <div className="segmented" role="tablist">
        <button type="button" role="tab" aria-selected={tab === 'form'} onClick={() => switchTab('form')}>Formular</button>
        <button type="button" role="tab" aria-selected={tab === 'json'} onClick={() => switchTab('json')}>JSON</button>
      </div>
      {tab === 'json' ? (
        <div>
          <textarea rows={22} value={jsonText} onChange={(e) => setJsonText(e.target.value)} spellCheck={false} aria-label="Policy-JSON" />
          {jsonErr && <div className="notice error">{jsonErr}</div>}
          <button type="button" onClick={applyJson}>Übernehmen</button>
        </div>
      ) : (
        <div>
          <NumInputs fields={TOP_FIELDS} value={policy} prefix="" onChange={(k, v) => set([k], v)} />
          <label className="check">
            <input type="checkbox" checked={policy.allow_single_client === true} onChange={(e) => set(['allow_single_client'], e.target.checked)} /> Einzel-Client-Modus (ein Client darf allein sperren)
          </label>
          {policy.allow_single_client === true && (
            <div className="notice warn">
              Nur für Setups mit einem einzigen Host gedacht. Decisions verlassen die Zone nie. Der Modus verringert den Schutz gegen einen kompromittierten oder fehlkonfigurierten Client.
            </div>
          )}
          <h4>k-Stufen (ab Clients, k)</h4>
          {tiers.map((t, i) => (
            <div key={i} className="inline-form">
              <input type="number" aria-label={`Stufe ${i} min`} value={tierVal(t, 'min_clients')} onChange={(e) => setTier(i, 'min_clients', e.target.value === '' ? NaN : Number(e.target.value))} />
              <input type="number" aria-label={`Stufe ${i} k`} value={tierVal(t, 'k')} onChange={(e) => setTier(i, 'k', e.target.value === '' ? NaN : Number(e.target.value))} />
              <button type="button" onClick={() => set(['k_tiers'], tiers.filter((_, j) => j !== i))}>Entfernen</button>
            </div>
          ))}
          <button type="button" onClick={() => set(['k_tiers'], [...tiers, { min_clients: Number(tierVal(tiers[tiers.length - 1], 'min_clients') || 0) + 1, k: 1 }])}>Stufe hinzufügen</button>
          <h4>Szenarien</h4>
          <div className="table-wrap"><table>
            <thead><tr><th>Name</th><th>Gewicht</th><th>Halbwertszeit (s)</th><th>Sperrumfang</th><th /></tr></thead>
            <tbody>
              {Object.entries(scenarios).map(([name, s]) => (
                <tr key={name}>
                  <td><code>{name}</code></td>
                  <td><input type="number" step="any" aria-label={`${name} Gewicht`} value={typeof s.weight === 'number' ? s.weight : ''} onChange={(e) => setScenario(name, 'weight', Number(e.target.value))} /></td>
                  <td><input type="number" aria-label={`${name} Halbwertszeit`} value={typeof s.half_life_secs === 'number' ? s.half_life_secs : ''} onChange={(e) => setScenario(name, 'half_life_secs', Number(e.target.value))} /></td>
                  <td>
                    <select aria-label={`${name} Sperrumfang`} value={typeof s.block_scope === 'string' ? s.block_scope : 'single'} onChange={(e) => setScenario(name, 'block_scope', e.target.value)}>
                      <option value="single">single</option>
                      <option value="slash64">slash64</option>
                    </select>
                  </td>
                  <td><button type="button" onClick={() => { const n = { ...scenarios }; delete n[name]; set(['scenarios'], n); }}>Entfernen</button></td>
                </tr>
              ))}
            </tbody>
          </table></div>
          <NewScenario existing={Object.keys(scenarios)} onAdd={(n) => set(['scenarios'], { ...scenarios, [n]: { weight: 1, half_life_secs: 3600, block_scope: 'single' } })} />
          <h4>Trust</h4>
          <NumInputs fields={TRUST_FIELDS} value={trust} prefix="trust." onChange={(k, v) => set(['trust', k], v)} />
          <h4>Peer-Quorum</h4>
          <NumInputs fields={PEER_FIELDS} value={peer} prefix="peer." onChange={(k, v) => set(['peer', k], v)} />
          <label className="check"><input type="checkbox" checked={peer.include_local_score === true} onChange={(e) => set(['peer', 'include_local_score'], e.target.checked)} /> Lokalen Score zur Summe addieren</label>
          <label className="check"><input type="checkbox" checked={peer.community_counts_as_quorum === true} onChange={(e) => set(['peer', 'community_counts_as_quorum'], e.target.checked)} /> Community-Quorum als Peer-Quorum gelten lassen</label>
          <p className="muted">Vertraut dem Quorum des Community-Masters statt dem eigenen Peer-Quorum: Eine vom Community-Master bestätigte Decision wird dann allein übernommen. Annahme-Policy und alle übrigen Prüfungen gelten weiter.</p>
        </div>
      )}
      {errs.length > 0 && (
        <div className="notice warn" role="alert">
          <ul>{errs.map((e) => <li key={e}>{e}</li>)}</ul>
        </div>
      )}
      <ErrorView error={save.error} />
      {save.isSuccess && <Notice kind="ok">Policy gespeichert.</Notice>}
      <button type="button" className="primary" disabled={errs.length > 0 || save.isPending || jsonDirty} onClick={() => save.mutate()}>Policy speichern</button>
      {jsonDirty && <span className="muted"> Änderungen im JSON erst übernehmen</span>}
    </div>
  );
}

function NewScenario({ existing, onAdd }: { existing: string[]; onAdd: (n: string) => void }) {
  const [name, setName] = useState('');
  const n = name.trim();
  return (
    <div className="inline-form">
      <input aria-label="Neues Szenario" value={name} onChange={(e) => setName(e.target.value)} placeholder="neues-szenario" />
      <button type="button" disabled={!n || existing.includes(n)} onClick={() => { onAdd(n); setName(''); }}>Szenario hinzufügen</button>
    </div>
  );
}

export function PolicyEditor({ zone }: { zone: string }) {
  const api = useApi();
  const q = useQuery({ queryKey: ['policy', zone], queryFn: () => api.policy(zone) });
  if (q.isLoading || q.error) return <Loading q={q} />;
  // key forces a fresh editor state per zone and server state.
  return <Editor key={`${zone}:${JSON.stringify(q.data)}`} zone={zone} initial={q.data as Obj} />;
}
