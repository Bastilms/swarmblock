import type { useZoneSelection } from '../lib/queries';
import { Loading } from './common';

export function ZoneSelect({ sel }: { sel: ReturnType<typeof useZoneSelection> }) {
  const { zones, zone, setZone } = sel;
  if (zones.isLoading || zones.error) return <Loading q={zones} />;
  if (!zones.data?.length) return <p className="muted">Keine Zonen sichtbar (Zonen anlegen oder Token-Scope pruefen).</p>;
  return (
    <label className="zone-select">
      Zone{' '}
      <select value={zone ?? ''} onChange={(e) => setZone(e.target.value)}>
        {zones.data.map((z) => (
          <option key={z.zone_id} value={z.zone_id}>
            {z.zone_id}
          </option>
        ))}
      </select>
    </label>
  );
}
