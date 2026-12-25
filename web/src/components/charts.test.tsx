import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { RangeSelect, TimeChart } from './charts';

const H = 3_600_000;
const starts = [0, H, 2 * H];

function counter(values: (number | null)[], extra: Partial<Parameters<typeof TimeChart>[0]> = {}) {
  return (
    <TimeChart
      title="Signale"
      kind="counter"
      range="24h"
      starts={starts}
      bucketMs={H}
      fromMs={0}
      sinceMs={0}
      parts={[{ label: 'angenommen', values, tone: 'main' }]}
      {...extra}
    />
  );
}

describe('TimeChart', () => {
  it('shows a short text instead of a frame for zero data', () => {
    render(counter([0, 0, 0]));
    expect(screen.getByText('Keine Werte im Zeitraum.')).toBeInTheDocument();
    expect(screen.queryByRole('group')).toBeNull();
  });

  it('says unknown when the whole range is a gap', () => {
    render(counter([null, null, null]));
    expect(screen.getByText('Unbekannt im gesamten Zeitraum.')).toBeInTheDocument();
  });

  it('reads a gap as "unbekannt" and large counts with separators', () => {
    render(counter([1234567, null, 0]));
    const group = screen.getByRole('group', { name: /Signale/ });
    const readout = () => group.querySelector('.chart-readout')?.textContent ?? '';
    fireEvent.keyDown(group, { key: 'ArrowRight' });
    expect(readout()).toMatch(/angenommen 1\.234\.567$/);
    fireEvent.keyDown(group, { key: 'ArrowRight' });
    expect(readout()).toMatch(/angenommen unbekannt$/);
    fireEvent.keyDown(group, { key: 'End' });
    expect(readout()).toMatch(/angenommen 0$/);
  });

  it('keeps the values as a table', () => {
    render(counter([4, 5, null]));
    const table = screen.getByRole('table');
    expect(within(table).getByRole('columnheader', { name: 'angenommen' })).toBeInTheDocument();
    expect(within(table).getByText('unbekannt')).toBeInTheDocument();
    expect(within(table).getByText('5')).toBeInTheDocument();
  });

  it('notes the start of the recording inside the range', () => {
    render(counter([1, 2, 3], { sinceMs: 2 * H, fromMs: 0 }));
    expect(screen.getByText(/Aufzeichnung seit/)).toBeInTheDocument();
  });

  it('draws a gauge with an unknown middle as two parts', () => {
    const { container } = render(
      <TimeChart title="Aktive Blöcke" kind="gauge" range="7d" starts={starts} bucketMs={H} fromMs={0} sinceMs={0} parts={[{ label: 'Blöcke', values: [1, null, 3], tone: 'main' }]} />,
    );
    // Each known value is isolated by the gap, so no segment connects two points.
    container.querySelectorAll('.ch-line').forEach((p) => expect(p.getAttribute('d')).not.toMatch(/L/));
    expect(container.querySelectorAll('.ch-dot')).toHaveLength(2);
    const legend = container.querySelector<HTMLElement>('.chart-legend')!;
    expect(within(legend).getByText('3')).toBeInTheDocument();
    expect(within(legend).getByText('letzter Wert')).toBeInTheDocument();
  });

  it('draws the unknown buckets as one area per run, without a dashed frame', () => {
    const { container } = render(counter([null, null, 5]));
    const unknown = container.querySelectorAll('.ch-unknown');
    expect(unknown).toHaveLength(1);
    expect(unknown[0]!.getAttribute('stroke-dasharray')).toBeNull();
    expect(screen.getByText('keine Daten')).toBeInTheDocument();
  });

  it('draws one area for each separate gap', () => {
    const { container } = render(counter([1, null, 2, null], { starts: [0, H, 2 * H, 3 * H] }));
    expect(container.querySelectorAll('.ch-unknown')).toHaveLength(2);
  });

  it('sums the known buckets in the legend', () => {
    const { container } = render(counter([null, 2, 3]));
    expect(within(container.querySelector<HTMLElement>('.chart-legend')!).getByText('5')).toBeInTheDocument();
  });

  it('keeps the readout empty until a bucket is chosen and points at the hint for screen readers', () => {
    const { container } = render(counter([1, 2, 3]));
    const group = screen.getByRole('group', { name: /Signale/ });
    const hint = document.getElementById(group.getAttribute('aria-describedby')!.split(' ')[0]!);
    expect(hint).toHaveTextContent('Zeitraum wählen: Maus, Tippen oder Pfeiltasten.');
    expect(hint).toHaveClass('visually-hidden');
    expect(container.querySelector('.chart-readout')).toHaveTextContent('');
  });

  it('shows a decimal gauge with decimal steps and two decimals', () => {
    const { container } = render(
      <TimeChart title="Trust" kind="gauge" decimals={2} range="24h" starts={starts} bucketMs={H} fromMs={0} sinceMs={0} parts={[{ label: 'Trust', values: [0.82, 0.5, null], tone: 'main' }]} />,
    );
    const axis = within(container.querySelector<HTMLElement>('.chart-svg')!);
    expect(axis.getByText('0,50')).toBeInTheDocument();
    expect(axis.getByText('1,00')).toBeInTheDocument();
    fireEvent.keyDown(screen.getByRole('group', { name: /Trust/ }), { key: 'ArrowRight' });
    expect(container.querySelector('.chart-readout')).toHaveTextContent(/Trust 0,82$/);
  });
});

describe('RangeSelect', () => {
  it('reports the chosen range and marks it as pressed', async () => {
    const onChange = vi.fn();
    render(<RangeSelect value="24h" onChange={onChange} />);
    expect(screen.getByRole('button', { name: '24 h' })).toHaveAttribute('aria-pressed', 'true');
    await userEvent.click(screen.getByRole('button', { name: '7 Tage' }));
    expect(onChange).toHaveBeenCalledWith('7d');
  });
});
