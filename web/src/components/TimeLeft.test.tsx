import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { TimeLeft } from './TimeLeft';

describe('TimeLeft', () => {
  it('shows the share of the lifetime left and the exact expiry in title', () => {
    const { container } = render(<TimeLeft createdMs={0} expiresMs={100} now={75} />);
    expect((container.querySelector('progress') as HTMLProgressElement).value).toBe(0.25);
    expect(screen.getByTitle(/\d/)).toBeInTheDocument();
  });

  it('clamps the line and shows expired entries as abgelaufen', () => {
    const { container, unmount } = render(<TimeLeft createdMs={0} expiresMs={100} now={-10} />);
    expect((container.querySelector('progress') as HTMLProgressElement).value).toBe(1);
    unmount();
    render(<TimeLeft createdMs={0} expiresMs={100} now={200} />);
    expect(screen.getByText('abgelaufen')).toBeInTheDocument();
    expect((document.querySelector('progress') as HTMLProgressElement).value).toBe(0);
  });
});
