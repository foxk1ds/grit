import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseScenarios, renderLines, syslogTimestamp } from '../lib/mentor/scenarios.ts';

const file = readFileSync('data/scenarios.json', 'utf8');

test('scenarios.json is valid and covers the three skills', () => {
  const list = parseScenarios(file);
  assert.deepEqual([...new Set(list.map((s) => s.skill))].sort(), ['leaked_password', 'ssh_password_guessing', 'sudo_misuse']);
});
test('rendered lines look like syslog and have no placeholders left', () => {
  for (const s of parseScenarios(file)) {
    for (const l of renderLines(s, new Date(2026, 11, 6, 9, 5, 1))) {
      assert.match(l, /^[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d demo-host \S+\[\d+\]: /);
      assert.doesNotMatch(l, /[{}]/);
    }
  }
});
test('timestamp pads the day with a space', () => {
  assert.equal(syslogTimestamp(new Date(2026, 11, 6, 9, 5, 1)), 'Dec  6 09:05:01');
  assert.equal(syslogTimestamp(new Date(2026, 0, 21, 23, 59, 59)), 'Jan 21 23:59:59');
});
test('bad scenario files are rejected', () => {
  const bad = (mutate: (s: Record<string, unknown>) => void) => {
    const d = JSON.parse(file); mutate(d.scenarios[0]); return () => parseScenarios(JSON.stringify(d));
  };
  assert.throws(bad((s) => { s.id = '../etc/passwd'; }));
  assert.throws(bad((s) => { s.skill = 'rm'; }));
  assert.throws(bad((s) => { s.lines = ['two\nlines']; }));
  assert.throws(bad((s) => { s.lines = []; }));
  assert.throws(bad((s) => { s.delay_ms = 999999; }));
  assert.throws(() => parseScenarios('{"scenarios":[]}'));
});
