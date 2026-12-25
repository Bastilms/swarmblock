import { describe, expect, it } from 'vitest';
import { addDockerSource, isContainerName, requestBodyBytes, sourceBytes } from './scenarios';

describe('addDockerSource', () => {
  it('ergänzt die Quelle vorn in einem einzeiligen Array und lässt andere Quellen unverändert', () => {
    const src = [
      '[[scenario]]',
      'name = "nginx-probe"',
      'sources = ["file:/var/log/nginx/access.log", "journald:nginx"]',
      'patterns = [\'^x$\']',
      '',
    ].join('\n');
    const r = addDockerSource(src, 'web-nginx');
    expect(r).toEqual({
      ok: true,
      added: 1,
      present: 0,
      text: src.replace('sources = ["file', 'sources = ["docker:web-nginx", "file'),
    });
  });

  it('ergänzt in einem mehrzeiligen Array auf eigener Zeile mit der Einrückung der Einträge', () => {
    const src = [
      '[[scenario]]',
      'name = "a"',
      'sources = [',
      '    # Access logs of both proxies',
      '    "file:/var/log/nginx/access.log",',
      '    "file:/var/log/apache2/access.log",',
      ']',
      '',
    ].join('\n');
    const r = addDockerSource(src, 'web-nginx');
    expect(r.ok && r.text).toBe(
      [
        '[[scenario]]',
        'name = "a"',
        'sources = [',
        '    # Access logs of both proxies',
        '    "docker:web-nginx",',
        '    "file:/var/log/nginx/access.log",',
        '    "file:/var/log/apache2/access.log",',
        ']',
        '',
      ].join('\n'),
    );
  });

  it('fügt nichts doppelt ein, wenn die Quelle schon in einem Szenario steht', () => {
    const src = '[[scenario]]\nname = "a"\nsources = ["docker:web-nginx", "file:/var/log/x.log"]\n';
    const r = addDockerSource(src, 'web-nginx');
    expect(r).toEqual({ ok: true, text: src, added: 0, present: 1 });
  });

  it('ändert Szenarien ohne file-Quelle nicht', () => {
    const src = [
      '[[scenario]]',
      'name = "ssh"',
      'sources = ["journald:sshd"]',
      '',
      '[[scenario]]',
      'name = "web"',
      "sources = ['file:/var/log/nginx/access.log']",
      '',
    ].join('\n');
    const r = addDockerSource(src, 'web-nginx');
    expect(r.ok && r.text).toBe(src.replace("sources = ['file", 'sources = ["docker:web-nginx", \'file'));
    expect(r.ok && r.added).toBe(1);
  });

  it('ignoriert Kommentare und Zeichenketten, die wie Tabellen aussehen', () => {
    const src = [
      '# [[scenario]]',
      '[[scenario]]',
      'name = "a"',
      'patterns = [',
      "  '''",
      'sources = ["file:/not/a/source"]',
      "'''",
      ']',
      'sources = ["file:/var/log/x.log"] # comment',
      '',
    ].join('\n');
    const r = addDockerSource(src, 'web');
    expect(r.ok && r.added).toBe(1);
    expect(r.ok && r.text).toContain('sources = ["docker:web", "file:/var/log/x.log"] # comment');
    expect(r.ok && r.text).toContain('sources = ["file:/not/a/source"]');
  });

  it('erkennt die Tabellenzeile mit Kommentar bei Windows-Zeilenenden', () => {
    const src = '[[scenario]] # web\r\nname = "a"\r\nsources = ["file:/var/log/x.log"]\r\n';
    const r = addDockerSource(src, 'web');
    expect(r).toEqual({
      ok: true,
      added: 1,
      present: 0,
      text: '[[scenario]] # web\r\nname = "a"\r\nsources = ["docker:web", "file:/var/log/x.log"]\r\n',
    });
  });

  it('ergänzt in einem mehrzeiligen Array mit Windows-Zeilenenden ohne gemischte Zeilenenden', () => {
    const src = '[[scenario]]\r\nname = "a"\r\nsources = [\r\n    "file:/var/log/nginx/access.log",\r\n    "file:/var/log/apache2/access.log",\r\n]\r\n';
    const r = addDockerSource(src, 'web-nginx');
    expect(r.ok && r.text).toBe(
      '[[scenario]]\r\nname = "a"\r\nsources = [\r\n    "docker:web-nginx",\r\n    "file:/var/log/nginx/access.log",\r\n    "file:/var/log/apache2/access.log",\r\n]\r\n',
    );
  });

  it('meldet, wenn kein Szenario eine file-Quelle hat', () => {
    const src = '[[scenario]]\nname = "ssh"\nsources = ["journald:sshd"]\n';
    expect(addDockerSource(src, 'web-nginx')).toEqual({ ok: false, reason: 'noFileSource' });
    expect(addDockerSource('', 'web-nginx')).toEqual({ ok: false, reason: 'noFileSource' });
  });

  it('lehnt einen ungültigen Container-Namen ab', () => {
    const src = '[[scenario]]\nname = "a"\nsources = ["file:/var/log/x.log"]\n';
    expect(addDockerSource(src, '')).toEqual({ ok: false, reason: 'name' });
    expect(addDockerSource(src, 'web nginx')).toEqual({ ok: false, reason: 'name' });
    expect(addDockerSource(src, 'a'.repeat(49))).toEqual({ ok: false, reason: 'name' });
  });
});

describe('isContainerName', () => {
  it('nimmt die Namen an, die der Client annimmt', () => {
    expect(isContainerName('web-nginx.1_a')).toBe(true);
    expect(isContainerName('a'.repeat(48))).toBe(true);
    expect(isContainerName('a/b')).toBe(false);
    expect(isContainerName('ä')).toBe(false);
  });
});

describe('sourceBytes', () => {
  it('zählt UTF-8-Bytes', () => {
    expect(sourceBytes('ab')).toBe(2);
    expect(sourceBytes('ä')).toBe(2);
  });
});

describe('requestBodyBytes', () => {
  it('zählt die Bytes der JSON-Anfrage mit escapten Zeichen', () => {
    expect(requestBodyBytes('a\n"\\')).toBe(sourceBytes('{"source":"a\\n\\"\\\\"}'));
  });
});
