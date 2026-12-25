import { useEffect, useState } from 'react';
import { useQuery, type Query } from '@tanstack/react-query';
import { useSearchParams } from 'react-router-dom';
import { useApi } from '../api/ApiProvider';
import type { Api } from '../api/endpoints';
import type { SeriesView } from '../api/types';
import { parseRange, type Range } from './series';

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

/** Range from ?range=, default 24 h. The choice stays in the URL. */
export function useRange(): [Range, (r: Range) => void] {
  const [params, setParams] = useSearchParams();
  const set = (r: Range) =>
    setParams((p) => {
      const n = new URLSearchParams(p);
      n.set('range', r);
      return n;
    });
  return [parseRange(params.get('range')), set];
}

const SERIES_REFRESH_MS = 60_000;

/** Old data stays visible while another range of the same zone (or client) loads. */
function keepSameScope<T>(prev: T | undefined, prevQuery: Query<T, Error, T, readonly unknown[]> | undefined, zone: string | null, client: string | null) {
  const key = prevQuery?.queryKey;
  return key && key[1] === zone && key[3] === client ? prev : undefined;
}

/** Options of a zone series; shared by the pages and the overview (one cache entry per zone and range). */
export function zoneSeriesQuery(api: Api, zone: string | null | undefined, range: Range, client?: string) {
  const z = zone ?? null;
  const c = client ?? null;
  return {
    queryKey: ['series', z, range, c] as const,
    queryFn: () => api.zoneSeries(z!, range, client),
    enabled: !!z,
    refetchInterval: SERIES_REFRESH_MS,
    placeholderData: (prev: SeriesView | undefined, prevQuery: Query<SeriesView, Error, SeriesView, readonly unknown[]> | undefined) =>
      keepSameScope(prev, prevQuery, z, c),
  };
}

export function useZoneSeries(zone: string | null | undefined, range: Range, client?: string) {
  const api = useApi();
  return useQuery(zoneSeriesQuery(api, zone, range, client));
}

export function usePeerSeries(range: Range) {
  const api = useApi();
  return useQuery({
    queryKey: ['peer-series', range],
    queryFn: () => api.peerSeries(range),
    refetchInterval: SERIES_REFRESH_MS,
    placeholderData: (prev: SeriesView | undefined) => prev,
  });
}
