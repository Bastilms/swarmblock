import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useApi } from '../api/ApiProvider';
import { ConfirmButton, ErrorView, Field, Loading, Notice, PageHeader, Time } from '../components/common';
import { useMe, usePeerSeries, useRange } from '../lib/queries';
import { RangeSelect, TimeChart } from '../components/charts';
import { bucketCount, bucketStarts, pointsOf, type Range } from '../lib/series';
import { canMaster } from '../lib/permissions';
import type { ImportPeerRequest, PeerPreview, PeerView, PolicyObject, SignedOffer, UpdatePeerRequest } from '../api/types';

const ROLES = ['peer', 'upstream_community', 'downstream_submaster'];
const TRUST = ['untrusted', 'observer', 'trusted', 'core'];
const MODES = ['none', 'observe', 'apply'];
/* German labels for the API values, which stay unchanged */
const ROLE_LABEL: Record<string, string> = { peer: 'Peer', upstream_community: 'Upstream-Community', downstream_submaster: 'Downstream-Sub-Master' };
const TRUST_LABEL: Record<string, string> = { untrusted: 'unvertraut', observer: 'Beobachter', trusted: 'vertraut', core: 'Kern' };
const MODE_LABEL: Record<string, string> = { none: 'keiner', observe: 'beobachten', apply: 'anwenden' };

type Parsed<T> = { ok: true; value: T } | { ok: false; error: string };

/** Reads a text as a JSON object; the master refuses anything else. */
function asObject<T extends object>(text: string, name: string): Parsed<T> {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return { ok: false, error: `${name} ist kein gültiges JSON.` };
  }
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return { ok: false, error: `${name} muss ein JSON-Objekt sein.` };
  return { ok: true, value: v as T };
}

function Fingerprints({ ca, keyId }: { ca: string; keyId: string }) {
  return (
    <dl className="fp">
      <dt>CA-Fingerprint</dt>
      <dd><code>{ca}</code></dd>
      <dt>Key-ID</dt>
      <dd><code>{keyId}</code></dd>
    </dl>
  );
}

/** Import in two steps: the offer is previewed, both fingerprints are compared out of band, then it is imported. */
function ImportForm() {
  const api = useApi();
  const qc = useQueryClient();
  const [text, setText] = useState('');
  const [parseError, setParseError] = useState<string | null>(null);
  const [offer, setOffer] = useState<SignedOffer | null>(null);
  const [preview, setPreview] = useState<PeerPreview | null>(null);
  const [role, setRole] = useState('peer');
  const [trust, setTrust] = useState('untrusted');
  const [mode, setMode] = useState('none');
  const [send, setSend] = useState(false);
  const [operator, setOperator] = useState('');
  const [enabled, setEnabled] = useState(true);
  const [compared, setCompared] = useState(false);

  const prev = useMutation({
    mutationFn: (o: SignedOffer) => api.previewPeer(o),
    onSuccess: (p) => {
      setPreview(p);
      setOperator(p.operator_id);
      setCompared(false);
    },
  });
  const imp = useMutation({
    mutationFn: (b: ImportPeerRequest) => api.importPeer(b),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['peers'] }),
  });
  const newOffer = () => {
    setPreview(null);
    setOffer(null);
    setText('');
    imp.reset();
  };

  const check = (e: React.FormEvent) => {
    e.preventDefault();
    const r = asObject<SignedOffer>(text, 'Angebot');
    if (!r.ok) {
      setParseError(r.error);
      return;
    }
    setParseError(null);
    setOffer(r.value);
    prev.mutate(r.value);
  };
  const importNow = () => {
    if (!offer || !preview) return;
    imp.mutate({
      offer,
      confirm: { ca_fingerprint: preview.ca_fingerprint, key_id: preview.key_id },
      role,
      trust_level: trust,
      receive_mode: mode,
      send_enabled: send,
      operator_id: operator.trim() || undefined,
      enabled,
    });
  };

  return (
    <section className="card stack-tight">
      <h3>Peer-Angebot importieren</h3>
      <form className="stack-tight" onSubmit={check}>
        <Field label="Signiertes Angebot des anderen Masters (JSON, aus „peer export“)">
          <textarea rows={5} value={text} onChange={(e) => { setText(e.target.value); setPreview(null); }} spellCheck={false} />
        </Field>
        {parseError && <div className="notice error" role="alert">{parseError}</div>}
        <div className="actions"><button type="submit" disabled={!text.trim() || prev.isPending}>Angebot prüfen</button></div>
      </form>
      <ErrorView error={prev.error} />

      {preview && (
        <>
          <Notice>
            Master <code>{preview.master_id}</code> · Betreiber {preview.operator_id || '–'} · Endpoint {preview.endpoint || '– (der andere Master wählt sich ein)'} · TLS-Name {preview.tls_server_name}
            <Fingerprints ca={preview.ca_fingerprint} keyId={preview.key_id} />
            Beide Fingerprints mit dem Betreiber des anderen Masters über einen zweiten Kanal vergleichen, bevor importiert wird.
          </Notice>
          <div className="grid">
            <Field label="Rolle"><select value={role} onChange={(e) => setRole(e.target.value)}>{ROLES.map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}</select></Field>
            <Field label="Trust-Stufe"><select value={trust} onChange={(e) => setTrust(e.target.value)}>{TRUST.map((r) => <option key={r} value={r}>{TRUST_LABEL[r]}</option>)}</select></Field>
            <Field label="Empfangsmodus"><select value={mode} onChange={(e) => setMode(e.target.value)}>{MODES.map((r) => <option key={r} value={r}>{MODE_LABEL[r]}</option>)}</select></Field>
            <Field label="Betreiber-ID (empfohlen bei anwenden)"><input value={operator} onChange={(e) => setOperator(e.target.value)} /></Field>
          </div>
          <div className="stack-tight">
          <label className="check"><input type="checkbox" checked={send} onChange={(e) => setSend(e.target.checked)} /> Senden an den Peer</label>
          <label className="check"><input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> Nach dem Import aktivieren</label>
          <label className="check">
            <input type="checkbox" checked={compared} onChange={(e) => setCompared(e.target.checked)} /> Beide Fingerprints stimmen mit dem Betreiber überein
          </label>
          </div>
          <div className="actions">
            <button type="button" className="primary" disabled={!compared || imp.isPending} onClick={importNow}>Importieren</button>
            <button type="button" onClick={newOffer}>Abbrechen</button>
          </div>
        </>
      )}
      <ErrorView error={imp.error} />
      {imp.data && preview && (
        <Notice kind={imp.data.ca_fingerprint === preview.ca_fingerprint && imp.data.key_id === preview.key_id ? 'ok' : 'warn'}>
          Peer <code>{imp.data.peer_id}</code> importiert. Vom Master gespeicherte Fingerprints:
          <Fingerprints ca={imp.data.ca_fingerprint} keyId={imp.data.key_id} />
          {imp.data.ca_fingerprint === preview.ca_fingerprint && imp.data.key_id === preview.key_id
            ? 'Stimmen mit dem Angebot überein.'
            : 'Abweichung zum Angebot! Peer entfernen und das Angebot neu prüfen.'}
          <div className="actions"><button type="button" onClick={newOffer}>Neues Angebot</button></div>
        </Notice>
      )}
    </section>
  );
}

/** The own offer and its fingerprints, for the operator of a peer master to compare and import. */
function OwnOffer() {
  const api = useApi();
  const own = useMutation({
    mutationFn: async () => {
      const offer = await api.ownPeerOffer();
      const prints = await api.previewPeer(offer);
      return { offer, prints };
    },
  });
  return (
    <section className="card stack-tight">
      <h3>Eigenes Angebot</h3>
      <div className="actions"><button type="button" onClick={() => own.mutate()} disabled={own.isPending}>Angebot anzeigen</button></div>
      <ErrorView error={own.error} />
      {own.data && (
        <>
          <Fingerprints ca={own.data.prints.ca_fingerprint} keyId={own.data.prints.key_id} />
          <Field label="Angebot (zum Kopieren für den anderen Master)">
            <textarea rows={6} readOnly value={JSON.stringify(own.data.offer, null, 2)} spellCheck={false} />
          </Field>
        </>
      )}
    </section>
  );
}

/** Settings and policies of one peer; the policies are JSON objects and are checked before they are sent. */
function PeerEditor({ peer, onDone }: { peer: PeerView; onDone: () => void }) {
  const api = useApi();
  const qc = useQueryClient();
  const [f, setF] = useState({
    endpoint: peer.endpoint, tls: peer.tls_server_name, operator: peer.operator_id, role: peer.role,
    trust: peer.trust_level, score: String(peer.trust_score), send: peer.send_enabled, canary: peer.canary, mode: peer.receive_mode,
    accept: JSON.stringify(peer.accept_policy ?? {}, null, 2), forward: JSON.stringify(peer.forward_policy ?? {}, null, 2),
    rates: JSON.stringify(peer.rate_limits ?? {}, null, 2),
  });
  const [formError, setFormError] = useState<string | null>(null);
  const upd = useMutation({
    mutationFn: (b: UpdatePeerRequest) => api.updatePeer(peer.peer_id, b),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['peers'] }),
  });
  const set = <K extends keyof typeof f>(k: K, v: (typeof f)[K]) => setF((s) => ({ ...s, [k]: v }));
  const submit = () => {
    const score = Number(f.score);
    if (!Number.isFinite(score)) return setFormError('Trust-Wert muss eine Zahl sein.');
    const accept = asObject<PolicyObject>(f.accept, 'Annahme-Policy');
    const forward = asObject<PolicyObject>(f.forward, 'Weiterleitungs-Policy');
    const rates = asObject<PolicyObject>(f.rates, 'Rate-Limits');
    for (const r of [accept, forward, rates]) if (!r.ok) return setFormError(r.error);
    setFormError(null);
    upd.mutate({
      // The master clears the confirmed addresses on any endpoint, even the same one: send it only when it changed.
      endpoint: f.endpoint !== peer.endpoint ? f.endpoint : undefined, tls_server_name: f.tls, operator_id: f.operator, role: f.role, trust_level: f.trust,
      trust_score: score, send_enabled: f.send, canary: f.canary, receive_mode: f.mode,
      accept_policy: accept.ok ? accept.value : undefined, forward_policy: forward.ok ? forward.value : undefined,
      rate_limits: rates.ok ? rates.value : undefined,
    });
  };
  return (
    <section className="card stack-tight">
      <h3>Peer {peer.peer_id} bearbeiten</h3>
      <div className="grid">
        <Field label="Endpoint"><input value={f.endpoint} onChange={(e) => set('endpoint', e.target.value)} /></Field>
        <Field label="TLS-Servername"><input value={f.tls} onChange={(e) => set('tls', e.target.value)} /></Field>
        <Field label="Betreiber-ID (leer = löschen)"><input value={f.operator} onChange={(e) => set('operator', e.target.value)} /></Field>
        <Field label="Rolle"><select value={f.role} onChange={(e) => set('role', e.target.value)}>{ROLES.map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}</select></Field>
        <Field label="Trust-Stufe"><select value={f.trust} onChange={(e) => set('trust', e.target.value)}>{TRUST.map((r) => <option key={r} value={r}>{TRUST_LABEL[r]}</option>)}</select></Field>
        <Field label="Trust-Wert"><input value={f.score} onChange={(e) => set('score', e.target.value)} /></Field>
        <Field label="Empfangsmodus"><select value={f.mode} onChange={(e) => set('mode', e.target.value)}>{MODES.map((r) => <option key={r} value={r}>{MODE_LABEL[r]}</option>)}</select></Field>
      </div>
      <div className="stack-tight">
      <label className="check"><input type="checkbox" checked={f.send} onChange={(e) => set('send', e.target.checked)} /> Senden an den Peer</label>
      <label className="check"><input type="checkbox" checked={f.canary} onChange={(e) => set('canary', e.target.checked)} /> Canary-Teilmenge (nur Sub-Master)</label>
      </div>
      <Field label="Annahme-Policy (JSON-Objekt)"><textarea rows={5} value={f.accept} onChange={(e) => set('accept', e.target.value)} spellCheck={false} /></Field>
      <Field label="Weiterleitungs-Policy (JSON-Objekt)"><textarea rows={5} value={f.forward} onChange={(e) => set('forward', e.target.value)} spellCheck={false} /></Field>
      <Field label="Rate-Limits (JSON-Objekt)"><textarea rows={5} value={f.rates} onChange={(e) => set('rates', e.target.value)} spellCheck={false} /></Field>
      {formError && <div className="notice error" role="alert">{formError}</div>}
      <ErrorView error={upd.error} />
      {upd.isSuccess && <Notice kind="ok">Gespeichert.</Notice>}
      <div className="actions">
        <button type="button" className="primary" disabled={upd.isPending} onClick={submit}>Speichern</button>
        <button type="button" onClick={onDone}>Schließen</button>
      </div>
    </section>
  );
}

/** Rejections per reason, one per line; none since the start shows a dash. */
function Rejections({ counts }: { counts: Record<string, number> }) {
  const entries = Object.entries(counts).filter(([, n]) => n > 0);
  if (entries.length === 0) return <>–</>;
  return <>{entries.map(([reason, n]) => <div key={reason}>{reason}: {n}</div>)}</>;
}

/** Decisions and messages over time for one peer; the peer is chosen from the peers in the series. Without a peer the section is left out. */
function PeerTrends({ range }: { range: Range }) {
  const [peer, setPeer] = useState<string | null>(null);
  const s = usePeerSeries(range);
  if (s.error) return <ErrorView error={s.error} />;
  if (!s.data) return <p className="muted">Lädt …</p>;
  const rows = s.data.series ?? [];
  const peers = [...new Set(rows.map((r) => r.label))].sort();
  if (peers.length === 0) return null;
  const shown = peer && peers.includes(peer) ? peer : peers[0]!;
  const n = bucketCount(s.data);
  const chart = { range, starts: bucketStarts(s.data, n), bucketMs: s.data.bucket_ms, fromMs: s.data.from_ms, sinceMs: s.data.since_ms, kind: 'counter' as const };
  // One peer: plain text, nothing to choose. Several peers: a selector that applies to all charts of the section.
  const select =
    peers.length === 1 ? (
      <span className="meta">Peer <code>{shown}</code></span>
    ) : (
      <label className="field">
        <span>Peer</span>
        <select value={shown} onChange={(e) => setPeer(e.target.value)}>
          {peers.map((p) => (
            <option key={p} value={p}>
              {p}
            </option>
          ))}
        </select>
      </label>
    );
  return (
    <section className="chart-section">
      <div className="chart-head">
        <h2>Verlauf</h2>
        {select}
      </div>
      <div className="charts">
        <TimeChart
          {...chart}
          title="Decisions"
          parts={[
            { label: 'übernommen', values: pointsOf(rows, 'decisions_adopted', shown, n), tone: 'main' },
            { label: 'zurückgezogen', values: pointsOf(rows, 'decisions_withdrawn', shown, n), tone: 'soft' },
          ]}
        />
        <TimeChart {...chart} title="Nachrichten" parts={[{ label: 'Nachrichten', values: pointsOf(rows, 'messages', shown, n), tone: 'main' }]} />
      </div>
    </section>
  );
}

export function Peers() {
  const [range, setRange] = useRange();
  const api = useApi();
  const canWrite = canMaster(useMe().data, 'admin');
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ['peers'], queryFn: () => api.peers(), refetchInterval: 15_000 });
  const [editing, setEditing] = useState<string | null>(null);
  const [keepKey, setKeepKey] = useState(false);
  const [withdrawn, setWithdrawn] = useState<string | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ['peers'] });
  const enable = useMutation({ mutationFn: (a: { id: string; enabled: boolean }) => api.peerEnabled(a.id, a.enabled), onSettled: refresh });
  const withdraw = useMutation({
    mutationFn: (id: string) => api.withdrawPeer(id),
    onSuccess: (r, id) => setWithdrawn(`${id}: ${r.withdrawn} Decisions zurückgezogen`),
    onSettled: refresh,
  });
  const remove = useMutation({ mutationFn: (id: string) => api.removePeer(id, keepKey), onSettled: refresh });
  return (
    <>
      <PageHeader title="Peers">
        <RangeSelect value={range} onChange={setRange} />
      </PageHeader>
      {!canWrite && <p className="muted">Schreibende Aktionen erfordern admin mit Geltungsbereich master.</p>}
      <Loading q={list} />
      <ErrorView error={enable.error ?? withdraw.error ?? remove.error} />
      {withdrawn && <Notice kind="ok">{withdrawn}</Notice>}
      {list.data?.length === 0 && <Notice>Keine Peers.</Notice>}
      {list.data && list.data.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Peer</th>
                <th>Verbindung</th>
                <th>Letzter Austausch</th>
                <th>Trust</th>
                <th>Decisions übernommen / beobachtet</th>
                <th>Abgelehnt nach Grund</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {list.data.map((p) => (
                <tr key={p.peer_id}>
                  <td>
                    <code>{p.peer_id}</code>
                    <div className="muted">{ROLE_LABEL[p.role] ?? p.role}</div>
                  </td>
                  <td><span className={`badge ${p.connected ? 'ok' : 'warn'}`}>{p.connected ? 'verbunden' : 'getrennt'}</span></td>
                  <td>{p.last_exchange_ms ? <Time ms={p.last_exchange_ms} /> : 'nie'}</td>
                  <td>{TRUST_LABEL[p.trust_level] ?? p.trust_level} ({p.trust_score})</td>
                  <td>{p.active_applied} / {p.active_observed}</td>
                  <td><Rejections counts={p.decision_results} /></td>
                  <td><span className={`badge ${p.enabled ? 'active' : 'suspended'}`}>{p.enabled ? 'aktiv' : 'deaktiviert'}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <PeerTrends range={range} />
      {canWrite && list.data && list.data.length > 0 && (
        <section className="card stack-tight">
          <h3>Aktionen</h3>
          <label className="check"><input type="checkbox" checked={keepKey} onChange={(e) => setKeepKey(e.target.checked)} /> Schlüssel beim Entfernen nicht sperren (erneuter Import möglich)</label>
          {list.data.map((p) => (
            <div key={p.peer_id} className="actions">
              <strong>{p.peer_id}</strong>
              <button type="button" onClick={() => setEditing(editing === p.peer_id ? null : p.peer_id)}>Bearbeiten</button>
              <ConfirmButton label={p.enabled ? 'Deaktivieren' : 'Aktivieren'} confirmLabel="Ja" danger={p.enabled} onConfirm={() => enable.mutate({ id: p.peer_id, enabled: !p.enabled })} />
              <ConfirmButton label="Decisions zurückziehen" confirmLabel="Ja, zurückziehen" danger onConfirm={() => withdraw.mutate(p.peer_id)} />
              <ConfirmButton label="Peer entfernen" confirmLabel={keepKey ? 'Ja, entfernen' : 'Ja, entfernen (Schlüssel wird gesperrt)'} danger onConfirm={() => remove.mutate(p.peer_id)} />
            </div>
          ))}
        </section>
      )}
      {canWrite && list.data?.map((p) => editing === p.peer_id && <PeerEditor key={p.peer_id} peer={p} onDone={() => setEditing(null)} />)}
      {canWrite && <ImportForm />}
      <OwnOffer />
    </>
  );
}
