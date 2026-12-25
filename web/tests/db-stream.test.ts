import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb, DbUnavailableError, listIncidents, incidentsSince, health, insertSimulationRun, snapshotCursor, dbPath, staleDbReason, moveDbAside } from '../lib/mentor/db.ts';
import { incidentEvents, parseCursor } from '../lib/mentor/stream.ts';
import { appendLines } from '../lib/mentor/simulate.ts';

const SCHEMA = readFileSync('tests/fixtures/schema-v1.sql', 'utf8'); // copy of grit/src/db/schema.sql
const dir = mkdtempSync(join(tmpdir(), 'mentor-test-'));
let n = 0;
function freshDb(): { path: string; writer: DatabaseSync } {
  const path = join(dir, `t${n++}.db`);
  const writer = new DatabaseSync(path);
  writer.exec(SCHEMA);
  return { path, writer };
}
// Plays Grit: the only writer of incidents.
function gritSave(w: DatabaseSync, id: string, count: number, lines: string[]) {
  const rev = Number((w.prepare('SELECT COALESCE(MAX(rev),0)+1 AS r FROM incidents').get() as { r: number }).r);
  w.prepare("INSERT INTO incidents (id,rev,category,source_ip,target_user,count,first_seen,last_seen,severity) VALUES (?,?,'ssh_password_guessing','203.0.113.1','bob',?,1,2,0) ON CONFLICT(id) DO UPDATE SET rev=?, count=?").run(id, rev, count, rev, count);
  w.prepare('DELETE FROM incident_lines WHERE incident_id=?').run(id);
  lines.forEach((t, i) => w.prepare('INSERT INTO incident_lines VALUES (?,?,?)').run(id, i + 1, t));
}

test('missing database gives a clear error and is not created', () => {
  const p = join(dir, 'nope.db');
  assert.throws(() => openDb(p), (e: unknown) => e instanceof DbUnavailableError && e.code === 'DB_MISSING' && /Start Grit first/.test(e.message));
  assert.throws(() => openDb(p)); // still missing: nothing created it
});
test('launcher check: missing, empty and v1 databases are fine; old ones are reported and moved aside, not deleted', () => {
  assert.equal(staleDbReason(join(dir, 'absent.db')), null);
  const empty = join(dir, 'empty.db'); new DatabaseSync(empty).close();
  assert.equal(staleDbReason(empty), null);
  assert.equal(staleDbReason(freshDb().path), null);
  const old = join(dir, 'old-launch.db');
  const d = new DatabaseSync(old); d.exec('CREATE TABLE incidents (id TEXT)'); d.close();
  writeFileSync(`${old}-wal`, '');
  assert.match(staleDbReason(old) ?? '', /older Grit/);
  const moved = moveDbAside(old, new Date('2026-12-21T10:20:30Z'));
  assert.equal(moved, `${old}.old-20261221-102030`);
  assert.ok(existsSync(moved) && existsSync(`${moved}-wal`) && !existsSync(old));
  const future = join(dir, 'future-launch.db');
  const f = new DatabaseSync(future); f.exec('PRAGMA user_version = 9'); f.close();
  assert.match(staleDbReason(future) ?? '', /version 9/);
  const junk = join(dir, 'junk.db');
  writeFileSync(junk, 'this is not a database, just text that is long enough to be read as a header');
  assert.match(staleDbReason(junk) ?? '', /not a Grit database/);
});
test('old or future schema versions are refused with a clear message', () => {
  const p = join(dir, 'old.db');
  const d = new DatabaseSync(p); d.exec('CREATE TABLE incidents (id TEXT, raw_log TEXT)'); d.close();
  assert.throws(() => openDb(p), (e: unknown) => e instanceof DbUnavailableError && e.code === 'DB_VERSION' && /version 0/.test(e.message));
  const p2 = join(dir, 'future.db');
  const d2 = new DatabaseSync(p2); d2.exec('PRAGMA user_version = 9'); d2.close();
  assert.throws(() => openDb(p2), /version 9/);
});
test('reads incidents with lines, newest first', () => {
  const { path, writer } = freshDb();
  gritSave(writer, 'A', 1, ['a1']); gritSave(writer, 'B', 2, ['b1', 'b2']); gritSave(writer, 'A', 3, ['a1', 'a2', 'a3']);
  const db = openDb(path);
  assert.deepEqual(listIncidents(db, 10).map((i) => [i.id, i.rev]), [['A', 3], ['B', 2]]);
  assert.deepEqual(incidentsSince(db, 2).map((i) => [i.id, i.lines.length]), [['A', 3]]);
  assert.equal(snapshotCursor(db, 1), 2);
  assert.equal(snapshotCursor(db, 50), 1); // A (rev 3) and B (rev 2)
  assert.equal(snapshotCursor(openDb(freshDb().path), 50), 0);
});
test('reading works while Grit holds the write lock (WAL)', () => {
  const { path, writer } = freshDb();
  gritSave(writer, 'A', 1, ['a']);
  writer.exec('BEGIN IMMEDIATE');
  const db = openDb(path);
  assert.equal(listIncidents(db, 5).length, 1);
  writer.exec('ROLLBACK');
});
test('health: alive only with a fresh heartbeat', () => {
  const { path, writer } = freshDb();
  const db = openDb(path);
  assert.equal(health(db, 100000, '/x').grit_alive, false);
  writer.prepare("INSERT INTO meta VALUES ('grit_heartbeat','100000')").run();
  assert.equal(health(db, 103000, '/x').grit_alive, true);
  assert.equal(health(db, 107000, '/x').grit_alive, false);
});
test('the server can write its own table, simulation_runs', () => {
  const { path } = freshDb();
  const db = openDb(path);
  assert.equal(insertSimulationRun(db, 'ssh_guess_1', 1700000000), 1);
  assert.equal(insertSimulationRun(db, 'ssh_guess_1', 1700000001), 2);
});
test('default database path follows GRIT_DB, then XDG', () => {
  assert.equal(dbPath({ GRIT_DB: '/a/b.db' }), '/a/b.db');
  assert.equal(dbPath({ XDG_DATA_HOME: '/x' }), '/x/grit/grit.db');
});

async function collect(gen: AsyncGenerator<string>, count: number): Promise<string[]> {
  // next() instead of for-await: breaking out of for-await would close the generator.
  const out: string[] = [];
  while (out.length < count) {
    const r = await gen.next();
    if (r.done) break;
    out.push(r.value);
  }
  return out;
}
test('stream: first connection gets the recent snapshot, then live updates', async () => {
  const { path, writer } = freshDb();
  gritSave(writer, 'A', 1, ['a1']);
  const db = openDb(path);
  const ac = new AbortController();
  const it = incidentEvents(db, undefined, ac.signal, { pollMs: 20 });
  const first = await collect(it, 2); // retry line + snapshot
  assert.match(first[0], /^retry: 1000/);
  assert.match(first[1], /^id: 1\nevent: incident\ndata: /);
  setTimeout(() => gritSave(writer, 'B', 1, ['b1']), 60); // a new attack arrives while connected
  const live = await collect(it, 1);
  const data = JSON.parse(live[0].split('data: ')[1]);
  assert.equal(data.id, 'B'); assert.deepEqual(data.lines, ['b1']);
  ac.abort();
});
test('stream: a long attack does not push older incidents out of the snapshot', async () => {
  const { path, writer } = freshDb();
  gritSave(writer, 'OLD', 1, ['o']);
  for (let i = 1; i <= 60; i++) gritSave(writer, 'BIG', i, ['b']);
  const ac = new AbortController();
  const got = await collect(incidentEvents(openDb(path), undefined, ac.signal, { pollMs: 20 }), 3);
  assert.deepEqual(got.slice(1).map((e) => JSON.parse(e.split('data: ')[1]).id), ['OLD', 'BIG']);
  ac.abort();
});
test('stream: resuming with Last-Event-ID skips what the browser already has', async () => {
  const { path, writer } = freshDb();
  gritSave(writer, 'A', 1, ['a']); gritSave(writer, 'B', 1, ['b']); gritSave(writer, 'A', 2, ['a', 'a2']);
  const ac = new AbortController();
  const got = await collect(incidentEvents(openDb(path), 2, ac.signal, { pollMs: 20 }), 2);
  assert.match(got[1], /^id: 3\n/); // only the update with rev 3
  assert.match(got[1], /"count":2/);
  ac.abort();
});
test('stream: stops when the client disconnects, and sends keep-alives', async () => {
  const { path } = freshDb();
  const ac = new AbortController();
  const it = incidentEvents(openDb(path), undefined, ac.signal, { pollMs: 10, keepAliveMs: 30 });
  const got = await collect(it, 2);
  assert.equal(got[1], ': keepalive\n\n');
  ac.abort();
  assert.equal((await it.next()).done, true);
});
test('cursor parsing accepts only plain numbers', () => {
  assert.equal(parseCursor('42'), 42);
  for (const bad of [null, '', '-1', '1e3', '12abc', ' 5', '9'.repeat(20)]) assert.equal(parseCursor(bad), undefined);
});
test('appendLines writes one line per call, in order, creating the file', async () => {
  const f = join(dir, 'sub', 'auth.log');
  await appendLines(f, ['one', 'two', 'three'], 0);
  await appendLines(f, ['four'], 0);
  assert.equal(readFileSync(f, 'utf8'), 'one\ntwo\nthree\nfour\n');
  writeFileSync(join(dir, 'x'), '');
});
