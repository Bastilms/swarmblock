import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useApi } from '../api/ApiProvider';
import { DryRunForm, ErrorView, Loading, Notice, PageHeader } from '../components/common';
import { canMaster } from '../lib/permissions';
import { useMe } from '../lib/queries';
import { fmtTime } from '../lib/format';

export function MasterDryRun() {
  const api = useApi();
  const qc = useQueryClient();
  const me = useMe();
  const status = useQuery({ queryKey: ['master-dry-run'], queryFn: () => api.masterDryRunStatus(), refetchInterval: 30_000 });
  const m = useMutation({
    mutationFn: (a: { enabled: boolean; until?: number }) => api.masterDryRun(a.enabled, a.until),
    onSettled: () => qc.invalidateQueries({ queryKey: ['master-dry-run'] }),
  });
  const s = status.data;
  return (
    <>
      <PageHeader title="Master-Dry-Run" />
      <Loading q={status} />
      {s && (
        <Notice kind={s.enabled ? 'warn' : 'ok'}>
          {s.enabled
            ? `Master-Dry-Run ist AKTIV${s.until_ms ? ` bis ${fmtTime(s.until_ms)}` : ' (ohne Frist)'}: Decisions werden nicht durchgesetzt.`
            : 'Master-Dry-Run ist aus.'}
        </Notice>
      )}
      {canMaster(me.data, 'admin') ? (
        <>
          <Notice kind="warn">Gilt für den gesamten Master (alle Zonen).</Notice>
          <DryRunForm current={s?.enabled} pending={m.isPending} onSubmit={(enabled, until) => m.mutate({ enabled, until })} />
          <ErrorView error={m.error} />
          {m.isSuccess && <Notice kind="ok">Gespeichert.</Notice>}
        </>
      ) : (
        <p className="meta">Umschalten erfordert admin mit Geltungsbereich master.</p>
      )}
    </>
  );
}
