import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useSearchParams } from 'react-router-dom';
import { useApi } from '../api/ApiProvider';

/** Signed-in caller (role, scope). */
export function useMe() {
  const api = useApi();
  return useQuery({ queryKey: ['me'], queryFn: () => api.me(), staleTime: 60_000 });
}

export function useZones() {
  const api = useApi();
  return useQuery({ queryKey: ['zones'], queryFn: () => api.zones() });
}

/** Active zone from ?zone=…, otherwise the first zone. */
export function useZoneSelection() {
  const zones = useZones();
  const [params, setParams] = useSearchParams();
  const wanted = params.get('zone');
  const list = zones.data ?? [];
  const zone = list.find((z) => z.zone_id === wanted)?.zone_id ?? list[0]?.zone_id ?? null;
  const setZone = (z: string) =>
    setParams((p) => {
      const n = new URLSearchParams(p);
      n.set('zone', z);
      n.delete('cursor');
      return n;
    });
  return { zones, zone, setZone };
}

/** Current time, refreshed every 30 seconds for relative times such as "noch 7 h". */
export function useNow(intervalMs = 30_000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(id);
  }, [intervalMs]);
  return now;
}
