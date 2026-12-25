import { useMemo, useState, type ChangeEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useApi } from '../api/ApiProvider';
import type { ScenarioPackageView } from '../api/types';
import { ConfirmButton, ErrorView, Field, Loading, Notice, PageHeader, Time } from '../components/common';
import { useMe } from '../lib/queries';
import { canMaster } from '../lib/permissions';
import { addDockerSource, MAX_SOURCE_BYTES, requestBodyBytes } from '../lib/scenarios';
// The package from the repository, so the panel has no copy of its own.
import defaultSource from '../../../scenarios/default.toml?raw';

export function Scenarios() {
  const api = useApi();
  const me = useMe().data;
  const q = useQuery({ queryKey: ['scenarios'], queryFn: () => api.scenarios() });
  return (
    <>
      <PageHeader title="Szenarien" />
      <Loading q={q} />
      {q.data && <ActivePackage view={q.data} />}
      {canMaster(me, 'admin') ? (
        <Distribute />
      ) : (
        <p className="meta">Verteilen erfordert die Rolle admin.</p>
      )}
    </>
  );
}

function ActivePackage({ view }: { view: ScenarioPackageView }) {
  return (
    <section className="card">
      <h2>Aktives Paket</h2>
      {view.version === 0 ? (
        <p className="muted">Noch kein Paket verteilt.</p>
      ) : (
        <dl>
          <dt>Version</dt>
          <dd>{view.version}</dd>
          <dt>Ausgestellt</dt>
          <dd>
            <Time ms={view.issued_at_ms} />
          </dd>
          <dt>Szenarien</dt>
          <dd>
            <ul className="signal-list">
              {view.scenarios.map((name) => (
                <li key={name}>
                  <code>{name}</code>
                </li>
              ))}
            </ul>
          </dd>
        </dl>
      )}
      <p className="meta">Der Quelltext des aktiven Pakets wird nicht angezeigt.</p>
    </section>
  );
}

function Distribute() {
  const api = useApi();
  const qc = useQueryClient();
  const [text, setText] = useState('');
  // A file that waits for confirmation because the text in the field would be replaced.
  const [incoming, setIncoming] = useState<string | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const [container, setContainer] = useState('');
  const [sourceNote, setSourceNote] = useState<{ kind: 'ok' | 'warn'; text: string } | null>(null);
  const tooLarge = useMemo(() => requestBodyBytes(text) > MAX_SOURCE_BYTES, [text]);
  const put = useMutation({
    mutationFn: () => api.putScenarios(text),
    onSuccess: (view) => qc.setQueryData(['scenarios'], view),
  });

  const onFile = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    if (file.size > MAX_SOURCE_BYTES) {
      setFileError('Die Datei ist größer als 1 MiB.');
      return;
    }
    setFileError(null);
    void file.text().then((content) => {
      if (text.trim() === '') setText(content);
      else setIncoming(content);
    });
  };

  const addSource = () => {
    const name = container.trim();
    const r = addDockerSource(text, name);
    if (!r.ok) {
      setSourceNote(
        r.reason === 'name'
          ? { kind: 'warn', text: 'Der Container-Name darf nur Buchstaben, Ziffern, Punkt, Unterstrich und Bindestrich enthalten, höchstens 48 Zeichen.' }
          : { kind: 'warn', text: 'Kein Szenario mit einer file-Quelle im Text.' },
      );
      return;
    }
    if (r.added > 0) {
      setText(r.text);
      setSourceNote({ kind: 'ok', text: `docker:${name} in ${r.added} ${r.added === 1 ? 'Szenario' : 'Szenarien'} ergänzt.` });
    } else {
      setSourceNote({ kind: 'ok', text: `docker:${name} steht schon in allen Szenarien mit file-Quelle.` });
    }
  };

  return (
    <section className="card stack-tight">
      <h2>Paket verteilen</h2>
      <p className="muted">Der Master signiert das Paket und sendet es an alle Clients.</p>

      <div className="actions">
        {text.trim() === '' ? (
          <button type="button" onClick={() => setText(defaultSource)}>
            Standardpaket laden
          </button>
        ) : (
          <ConfirmButton label="Standardpaket laden" confirmLabel="Ja, Text ersetzen" onConfirm={() => setText(defaultSource)} />
        )}
      </div>

      <Field label="Datei laden (.toml, höchstens 1 MiB)">
        <input type="file" accept=".toml,text/plain" onChange={onFile} />
      </Field>
      {fileError && <p className="field-error" role="alert">{fileError}</p>}
      {incoming !== null && (
        <Notice kind="warn">
          <p>Der Text im Feld wird durch die Datei ersetzt.</p>
          <div className="actions">
            <ConfirmButton
              label="Datei übernehmen"
              confirmLabel="Ja, Text ersetzen"
              onConfirm={() => {
                setText(incoming);
                setIncoming(null);
              }}
            />
            <button type="button" onClick={() => setIncoming(null)}>
              Abbrechen
            </button>
          </div>
        </Notice>
      )}

      <Field label="TOML-Quelltext">
        <textarea rows={18} spellCheck={false} value={text} onChange={(e) => setText(e.target.value)} />
      </Field>
      {tooLarge && <p className="field-error" role="alert">Der Text ist zu groß: Die Anfrage an den Master darf höchstens 1 MiB haben.</p>}

      <div className="inline-form">
        <Field label="Container">
          <input value={container} onChange={(e) => setContainer(e.target.value)} placeholder="web-nginx" spellCheck={false} />
        </Field>
        <button type="button" disabled={container.trim() === ''} onClick={addSource}>
          Als Quelle ergänzen
        </button>
      </div>
      <p className="meta">Am Client muss die Docker-Quelle in der client.toml eingerichtet sein.</p>
      {sourceNote && <Notice kind={sourceNote.kind}>{sourceNote.text}</Notice>}

      <p className="meta">Namen eigener Szenarien müssen auch in der Policy der Zone stehen, sonst lehnt der Master die Meldungen ab.</p>
      <div className="actions">
        <ConfirmButton
          label="Verteilen"
          className="primary"
          confirmLabel="Ja, auf allen Clients ersetzen"
          disabled={text.trim() === '' || tooLarge || put.isPending}
          onConfirm={() => put.mutate()}
        />
      </div>
      <ErrorView error={put.error} />
      {put.isSuccess && (
        <Notice kind="ok">
          Verteilt: Version {put.data.version}, {put.data.scenarios.length} Szenarien ({put.data.scenarios.join(', ')}).
        </Notice>
      )}
    </section>
  );
}
