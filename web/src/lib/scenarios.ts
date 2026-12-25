/** Upper limit of the request body that carries a scenario source (wire.MaxPackageBytes). */
export const MAX_SOURCE_BYTES = 1 << 20;

/** Same rule as scenario.ValidAppName in internal/scenario: 1 to 48 of [A-Za-z0-9._-]. */
export function isContainerName(name: string): boolean {
  return /^[A-Za-z0-9._-]{1,48}$/.test(name);
}

export function sourceBytes(text: string): number {
  return new TextEncoder().encode(text).length;
}

/** Bytes of the JSON body that putScenarios sends (api/endpoints.ts), which the master limits. */
export function requestBodyBytes(text: string): number {
  return sourceBytes(JSON.stringify({ source: text }));
}

export type AddSourceResult =
  | { ok: true; text: string; added: number; present: number }
  | { ok: false; reason: 'name' | 'noFileSource' };

/**
 * Adds "docker:<container>" as first entry to the `sources` array of every scenario that has a
 * `file:` source. A scanner instead of a TOML parser keeps comments, formatting and other sources
 * as they are; it understands strings (also multi-line) and comments inside the arrays.
 */
export function addDockerSource(text: string, container: string): AddSourceResult {
  if (!isContainerName(container)) return { ok: false, reason: 'name' };
  const entry = `"docker:${container}"`;
  const wanted = `docker:${container}`;
  const edits: { at: number; insert: string }[] = [];
  let fileScenarios = 0;
  let present = 0;
  let inScenario = false;
  let lineStart = true;
  let i = 0;
  while (i < text.length) {
    const c = text[i]!;
    if (c === '\n') {
      lineStart = true;
      i++;
      continue;
    }
    if (c === ' ' || c === '\t' || c === '\r') {
      i++;
      continue;
    }
    if (c === '#') {
      i = eolIndex(text, i);
      continue;
    }
    const atLineStart = lineStart;
    lineStart = false;
    if (atLineStart && c === '[') {
      const end = eolIndex(text, i);
      // Cut at the first '#': a regex does not cross '\r' and is quadratic on many '#'.
      const line = text.slice(i, end);
      const hash = line.indexOf('#');
      inScenario = (hash < 0 ? line : line.slice(0, hash)).trim() === '[[scenario]]';
      i = end;
      continue;
    }
    if (c === '"' || c === "'") {
      const end = stringEnd(text, i);
      i = end < 0 ? text.length : end;
      continue;
    }
    if (atLineStart && c === 's') {
      const key = /sources[ \t]*=[ \t]*\[/y;
      key.lastIndex = i;
      const m = key.exec(text);
      if (m) {
        const open = i + m[0].length - 1;
        const arr = scanArray(text, open);
        if (!arr) {
          i = open + 1;
          continue;
        }
        i = arr.close + 1;
        if (!inScenario || !arr.items.some((s) => s.startsWith('file:'))) continue;
        fileScenarios++;
        if (arr.items.includes(wanted)) present++;
        else edits.push(insertion(text, open, arr.first, arr.close, entry));
        continue;
      }
    }
    i++;
  }
  if (fileScenarios === 0) return { ok: false, reason: 'noFileSource' };
  let out = text;
  for (const e of edits.reverse()) out = out.slice(0, e.at) + e.insert + out.slice(e.at);
  return { ok: true, text: out, added: edits.length, present };
}

function eolIndex(text: string, from: number): number {
  const n = text.indexOf('\n', from);
  return n < 0 ? text.length : n;
}

/** Index after the closing quote of the string starting at `i`, or -1 if it is not closed. */
function stringEnd(text: string, i: number): number {
  const q = text[i]!;
  if (text.startsWith(q.repeat(3), i)) {
    const close = text.indexOf(q.repeat(3), i + 3);
    return close < 0 ? -1 : close + 3;
  }
  for (let j = i + 1; j < text.length; j++) {
    const c = text[j];
    if (c === '\n') return -1;
    if (q === '"' && c === '\\') {
      j++;
      continue;
    }
    if (c === q) return j + 1;
  }
  return -1;
}

/** Strings of an array of strings; `first` is the index of the first token (or of `]` when empty). */
function scanArray(text: string, open: number): { close: number; items: string[]; first: number } | null {
  const items: string[] = [];
  let first = -1;
  let i = open + 1;
  while (i < text.length) {
    const c = text[i]!;
    if (c === ']') return { close: i, items, first: first < 0 ? i : first };
    if (c === '#') {
      i = eolIndex(text, i);
      continue;
    }
    if (c === ',' || /\s/.test(c)) {
      i++;
      continue;
    }
    if (c !== '"' && c !== "'") return null;
    if (first < 0) first = i;
    const end = stringEnd(text, i);
    if (end < 0) return null;
    const body = text.startsWith(c.repeat(3), i) ? 3 : 1;
    items.push(text.slice(i + body, end - body));
    i = end;
  }
  return null;
}

/** Where the new entry goes: its own line for multi-line arrays, otherwise in front of the first entry. */
function insertion(text: string, open: number, first: number, close: number, entry: string): { at: number; insert: string } {
  if (first === close) return { at: first, insert: entry };
  const gap = text.slice(open + 1, first);
  const nl = gap.lastIndexOf('\n');
  if (nl >= 0) {
    const at = open + 1 + nl + 1;
    // Keep the line ends of the array: CRLF files get CRLF lines.
    const eol = nl > 0 && gap[nl - 1] === '\r' ? '\r\n' : '\n';
    return { at, insert: `${text.slice(at, first)}${entry},${eol}` };
  }
  return { at: first, insert: `${entry}, ` };
}
