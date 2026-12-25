import { useId, useLayoutEffect, useRef, useState, type KeyboardEvent, type ReactNode } from 'react';
import {
  axisLabelIndices,
  bucketLabel,
  bucketSpanLabel,
  countText,
  RANGE_LABEL,
  RANGES,
  sinceNote,
  total,
  valueAxis,
  valueText,
  type Range,
} from '../lib/series';

/** main and soft: neutral solid; accent: the one bright element of a page; hatch and warn: striped. */
export type ChartTone = 'main' | 'soft' | 'accent' | 'hatch' | 'warn';

export interface ChartPart {
  label: string;
  values: (number | null)[];
  tone: ChartTone;
}

const PAD_L = 52;
const PAD_R = 8;
const PAD_T = 8;
const PAD_B = 24;
const PLOT_H = 160;
const BAR_MAX = 40;
/** Narrower unknown areas get no "keine Daten" text. */
const UNKNOWN_LABEL_MIN_W = 84;

/** Width of the element, so the SVG uses real pixels and text is not scaled. */
function useElementWidth<T extends HTMLElement>(fallback: number) {
  const ref = useRef<T>(null);
  const [width, setWidth] = useState(fallback);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const set = () => setWidth(Math.max(240, Math.floor(el.clientWidth)));
    set();
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(set);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return { ref, width };
}

/** Striped fill for hatch and warn: the pattern lines take their colour from styles.css. */
function Patterns({ id }: { id: string }) {
  return (
    <defs>
      {(['hatch', 'warn'] as const).map((tone) => (
        <pattern key={tone} id={`${id}-${tone}`} width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
          <line x1="0" y1="0" x2="0" y2="6" className={`ch-stripe ch-stripe-${tone}`} />
        </pattern>
      ))}
    </defs>
  );
}

/** Runs of consecutive unknown buckets, as first and last index. */
function unknownRuns(unknown: boolean[]): [number, number][] {
  const runs: [number, number][] = [];
  unknown.forEach((u, i) => {
    if (!u) return;
    const last = runs[runs.length - 1];
    if (last && last[1] === i - 1) last[1] = i;
    else runs.push([i, i]);
  });
  return runs;
}

/**
 * Time chart: counters as stacked bars (at most three parts), gauges as a line. Unknown buckets
 * are one quiet area ("keine Daten"); zero data is a short text instead of a frame.
 * The values are readable on hover, with Tab and arrow keys, and as a table.
 * `decimals` is for gauges with small values (trust 0.82); counts are whole.
 */
export function TimeChart({
  title,
  kind,
  range,
  starts,
  bucketMs,
  fromMs,
  sinceMs,
  parts,
  className,
  controls,
  decimals = 0,
}: {
  title: string;
  className?: string;
  controls?: ReactNode;
  kind: 'counter' | 'gauge';
  range: Range;
  starts: number[];
  bucketMs: number;
  fromMs: number;
  sinceMs: number;
  parts: ChartPart[];
  decimals?: number;
}) {
  const id = useId().replace(/[^a-zA-Z0-9]/g, '');
  const hintId = `${id}-hint`;
  const readoutId = `${id}-readout`;
  const { ref, width } = useElementWidth<HTMLDivElement>(640);
  const [sel, setSel] = useState<number | null>(null);
  const n = starts.length;
  const totals: (number | null)[] = Array.from({ length: n }, (_, i) =>
    kind === 'gauge' ? (parts[0]?.values[i] ?? null) : total(parts.map((p) => p.values[i] ?? null)),
  );
  const known = totals.filter((v): v is number => v !== null);
  const hasValue = known.some((v) => v > 0);
  const note = sinceNote(sinceMs, fromMs);
  const meta = note && <p className="meta">{note}</p>;
  const valueOf = (v: number | null) => valueText(v, decimals);

  let body: ReactNode;
  if (n === 0 || (!hasValue && known.length === 0)) {
    body = <p className="chart-empty">Unbekannt im gesamten Zeitraum.</p>;
  } else if (!hasValue) {
    body = <p className="chart-empty">Keine Werte im Zeitraum.</p>;
  } else {
    const innerW = Math.max(1, width - PAD_L - PAD_R);
    const innerH = PLOT_H;
    const slot = innerW / n;
    const barW = Math.min(BAR_MAX, slot * 0.7);
    const axis = valueAxis(Math.max(...known), decimals === 0);
    const y = (v: number) => PAD_T + innerH - (v / axis.max) * innerH;
    const x = (i: number) => PAD_L + i * slot;
    const labels = axisLabelIndices(starts, range, Math.floor(innerW / 72));
    const svgH = PAD_T + innerH + PAD_B;
    const line = kind === 'gauge' ? parts[0] : undefined;
    const pathSegments: string[] = [];
    let current = '';
    if (line) {
      line.values.forEach((v, i) => {
        if (v === null) {
          if (current) pathSegments.push(current);
          current = '';
          return;
        }
        current += `${current ? 'L' : 'M'}${x(i) + slot / 2} ${y(v)} `;
      });
      if (current) pathSegments.push(current);
    }
    body = (
      <svg className="chart-svg" width={width} height={svgH} viewBox={`0 0 ${width} ${svgH}`} aria-hidden="true" focusable="false">
        <Patterns id={id} />
        {axis.ticks.map((t) => (
          <g key={t}>
            <line className="ch-grid" x1={PAD_L} x2={width - PAD_R} y1={y(t)} y2={y(t)} />
            <text className="ch-tick" x={PAD_L - 8} y={y(t) + 4} textAnchor="end">
              {valueOf(t)}
            </text>
          </g>
        ))}
        {labels.map((i) => (
          <text key={i} className="ch-tick" x={x(i) + slot / 2} y={PAD_T + innerH + 16} textAnchor="middle">
            {bucketLabel(starts[i]!, range)}
          </text>
        ))}
        {unknownRuns(totals.map((t) => t === null)).map(([first, last]) => {
          const x0 = x(first);
          const w = x(last) + slot - x0;
          return (
            <g key={first}>
              <rect className="ch-unknown" x={x0} y={PAD_T} width={w} height={innerH} />
              {w >= UNKNOWN_LABEL_MIN_W && (
                <text className="ch-unknown-label" x={x0 + 8} y={PAD_T + 16}>
                  keine Daten
                </text>
              )}
            </g>
          );
        })}
        {kind === 'counter' &&
          totals.map((tot, i) => {
            if (tot === null) return null;
            let base = 0;
            return parts.map((p) => {
              const v = p.values[i] ?? 0;
              if (v <= 0) return null;
              const top = y(base + v);
              const bottom = y(base);
              base += v;
              return (
                <rect
                  key={`${i}-${p.label}`}
                  className={`ch-part ch-part-${p.tone}`}
                  x={x(i) + (slot - barW) / 2}
                  y={Math.min(top, bottom - 1)}
                  width={barW}
                  height={Math.max(1, bottom - top)}
                  fill={p.tone === 'hatch' || p.tone === 'warn' ? `url(#${id}-${p.tone})` : undefined}
                />
              );
            });
          })}
        {line &&
          pathSegments.map((d) => <path key={d} className="ch-line" d={d} fill="none" />)}
        {line &&
          line.values.map((v, i) =>
            v === null ? null : <circle key={i} className="ch-dot" cx={x(i) + slot / 2} cy={y(v)} r={2.5} />,
          )}
        {sel !== null && <line className="ch-cursor" x1={x(sel) + slot / 2} x2={x(sel) + slot / 2} y1={PAD_T} y2={PAD_T + innerH} />}
        {starts.map((_, i) => (
          <rect
            key={i}
            className="ch-hit"
            x={x(i)}
            y={PAD_T}
            width={slot}
            height={innerH}
            onPointerEnter={() => setSel(i)}
            onPointerDown={() => setSel(i)}
          />
        ))}
      </svg>
    );
  }

  const readout = (i: number) => {
    const parts_ = parts.map((p) => `${p.label} ${valueOf(p.values[i] ?? null)}`).join(', ');
    return `${bucketSpanLabel(starts[i]!, bucketMs, range)}: ${parts_}`;
  };
  const onKey = (e: KeyboardEvent<HTMLDivElement>) => {
    if (n === 0) return;
    const at = sel ?? n - 1;
    let next: number | null = null;
    if (e.key === 'ArrowRight') next = Math.min(n - 1, sel === null ? 0 : at + 1);
    else if (e.key === 'ArrowLeft') next = Math.max(0, sel === null ? n - 1 : at - 1);
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = n - 1;
    if (next !== null) {
      e.preventDefault();
      setSel(next);
    }
  };
  /** Legend value: the sum of the known buckets for counters, the last known value for gauges. */
  const legendValue = (p: ChartPart) => {
    if (kind === 'gauge') return valueOf([...p.values].reverse().find((v) => v !== null) ?? null);
    return countText(total(p.values));
  };
  return (
    <section className={`card chart${className ? ` ${className}` : ''}`}>
      <div className="chart-head">
        <h3>{title}</h3>
        {controls}
      </div>
      {meta}
      <div className="chart-body" ref={ref}>
        {body}
      </div>
      {hasValue && (
        <>
          <div
            className="chart-focus"
            role="group"
            tabIndex={0}
            aria-label={`${title}, Werte mit Pfeiltasten wählen`}
            aria-describedby={`${hintId} ${readoutId}`}
            onKeyDown={onKey}
          >
            <ul className="chart-legend">
              {parts.map((p) => (
                <li key={p.label}>
                  <span className={`chart-swatch ch-swatch-${p.tone}`} aria-hidden="true" />
                  <span>{p.label}</span>
                  <span className="num">{legendValue(p)}</span>
                  {kind === 'gauge' && <span className="meta">letzter Wert</span>}
                </li>
              ))}
            </ul>
            <p id={readoutId} className="chart-readout">
              {sel === null ? '' : readout(sel)}
            </p>
          </div>
          <span id={hintId} className="visually-hidden">
            Zeitraum wählen: Maus, Tippen oder Pfeiltasten.
          </span>
          <details className="chart-table">
            <summary>Werte als Tabelle</summary>
            <div className="table-wrap">
              <table>
                <caption>{title}</caption>
                <thead>
                  <tr>
                    <th>Zeitraum</th>
                    {parts.map((p) => (
                      <th key={p.label} className="num">
                        {p.label}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {starts.map((_, i) => (
                    <tr key={i}>
                      <td className="nowrap">{bucketSpanLabel(starts[i]!, bucketMs, range)}</td>
                      {parts.map((p) => (
                        <td key={p.label} className="num">
                          {valueOf(p.values[i] ?? null)}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </details>
        </>
      )}
    </section>
  );
}

/** Ranking as bars, the share of the largest value. */
export function RankedBars({ items, empty }: { items: { label: string; count: number | null }[]; empty: string }) {
  if (items.length === 0) return <p className="muted">{empty}</p>;
  const max = Math.max(0, ...items.map((i) => i.count ?? 0));
  return (
    <ul className="signal-list">
      {items.map((s) => (
        <li key={s.label}>
          <div className="signal-head">
            <span>{s.label}</span>
            <span className="num">{countText(s.count)}</span>
          </div>
          <svg className="signal-bar" width="100%" height="4" aria-hidden="true" focusable="false">
            <rect x="0" y="0" width={`${max > 0 ? ((s.count ?? 0) / max) * 100 : 0}%`} height="4" rx="2" />
          </svg>
        </li>
      ))}
    </ul>
  );
}

/** Range choice; the value lives in the URL query (?range=). */
export function RangeSelect({ value, onChange }: { value: Range; onChange: (r: Range) => void }) {
  return (
    <div className="segmented" role="group" aria-label="Zeitraum">
      {RANGES.map((r) => (
        <button key={r} type="button" aria-pressed={r === value} onClick={() => onChange(r)}>
          {RANGE_LABEL[r]}
        </button>
      ))}
    </div>
  );
}
