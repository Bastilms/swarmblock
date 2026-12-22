import { describe, expect, it } from 'vitest';
import { adjustWarning } from './adjust';

describe('adjustWarning', () => {
  it('names the blocks that are retried and stays silent when all were adjusted', () => {
    expect(adjustWarning({ cut: 1, lifted: 0, kept: 0, failed: 2 })).toBe(
      'Gespeichert. 2 Sperren konnten noch nicht angepasst werden, der Master versucht es erneut',
    );
    expect(adjustWarning({ cut: 1, lifted: 0, kept: 0, failed: 0 })).toBeNull();
    expect(adjustWarning(undefined)).toBeNull();
  });
});
