// Scenarios live in data/scenarios.json (written and reviewed by the team, tracked in Git).
// The browser can only name a scenario by id. It never sends log text, paths or commands.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

export interface Scenario {
  id: string;
  skill: string;
  title: string;
  difficulty: number;
  correct_type: string;
  evidence_rule: string;
  safe_actions: string[];
  delay_ms: number;
  lines: string[]; // templates: {ts} {pid} {host}
}

const ID = /^[a-z0-9_]{1,40}$/;
const SKILLS = ['ssh_password_guessing', 'sudo_misuse', 'leaked_password'];

export function parseScenarios(text: string): Scenario[] {
  const data = JSON.parse(text) as { scenarios?: Scenario[] };
  const list = data.scenarios;
  if (!Array.isArray(list) || list.length === 0) throw new Error('scenarios.json: "scenarios" must be a non-empty array');
  const seen = new Set<string>();
  for (const s of list) {
    if (typeof s.id !== 'string' || !ID.test(s.id)) throw new Error(`scenarios.json: bad id ${JSON.stringify(s.id)}`);
    if (seen.has(s.id)) throw new Error(`scenarios.json: duplicate id ${s.id}`);
    seen.add(s.id);
    if (!SKILLS.includes(s.skill)) throw new Error(`scenarios.json: ${s.id} has unknown skill ${s.skill}`);
    if (!Array.isArray(s.lines) || s.lines.length === 0 || s.lines.length > 30) throw new Error(`scenarios.json: ${s.id} needs 1-30 lines`);
    for (const l of s.lines) {
      if (typeof l !== 'string' || l.length > 400 || /[\r\n\0]/.test(l)) throw new Error(`scenarios.json: ${s.id} has an invalid line`);
    }
    if (!Number.isInteger(s.delay_ms) || s.delay_ms < 0 || s.delay_ms > 2000) throw new Error(`scenarios.json: ${s.id} delay_ms must be 0-2000`);
  }
  return list;
}

let cache: Scenario[] | undefined;
export function loadScenarios(file = join(process.cwd(), 'data', 'scenarios.json')): Scenario[] {
  if (!cache) cache = parseScenarios(readFileSync(/*turbopackIgnore: true*/ file, 'utf8'));
  return cache;
}

export function findScenario(id: unknown): Scenario | undefined {
  return typeof id === 'string' ? loadScenarios().find((s) => s.id === id) : undefined;
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
// "Dec  6 09:05:01": syslog style, day padded with a space.
export function syslogTimestamp(d: Date): string {
  const p = (n: number) => String(n).padStart(2, '0');
  return `${MONTHS[d.getMonth()]} ${String(d.getDate()).padStart(2, ' ')} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export function renderLines(s: Scenario, now: Date, basePid = 20000): string[] {
  return s.lines.map((tpl, i) =>
    tpl.replaceAll('{ts}', syslogTimestamp(now)).replaceAll('{host}', 'demo-host').replaceAll('{pid}', String(basePid + i)),
  );
}
