// Read access to Grit's SQLite database, plus the few tables the web server owns.
// Grit creates and upgrades the database. This file only opens it and checks the version.
// One writer per table: the web server writes simulation_runs (and later attempts, skills,
// explanations). It never writes incidents, incident_lines or meta.
import { DatabaseSync } from 'node:sqlite';
import { existsSync, renameSync } from 'node:fs';
import { homedir } from 'node:os';

export const SCHEMA_VERSION = 1;

export type DbErrorCode = 'DB_MISSING' | 'DB_VERSION';
export class DbUnavailableError extends Error {
  code: DbErrorCode;
  constructor(code: DbErrorCode, message: string) {
    super(message);
    this.code = code;
  }
}

export interface Incident {
  id: string;
  rev: number;
  category: string;
  source_ip: string;
  target_user: string;
  count: number;
  first_seen: number;
  last_seen: number;
  severity: number; // 0 info, 1 warning, 2 critical
  lines: string[];
}

export interface Health {
  db_version: number;
  grit_alive: boolean;
  grit_heartbeat_ms: number | null;
  log_path: string;
}

type Env = Record<string, string | undefined>;

// Same order Grit uses, so both find the same file.
function dataDir(env: Env): string {
  return `${env.XDG_DATA_HOME || `${env.HOME || homedir()}/.local/share`}/grit`;
}
export function dbPath(env: Env = process.env): string {
  return env.GRIT_DB || `${dataDir(env)}/grit.db`;
}
export function logPath(env: Env = process.env): string {
  return env.GRIT_LOG || `${dataDir(env)}/demo/auth.log`;
}

export function openDb(path: string = dbPath()): DatabaseSync {
  // Never create the file: an empty database would hide "Grit has not run yet".
  if (!existsSync(/*turbopackIgnore: true*/ path)) {
    throw new DbUnavailableError('DB_MISSING', `Grit database not found at ${path}. Start Grit first.`);
  }
  const db = new DatabaseSync(path);
  db.exec('PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;');
  const row = db.prepare('PRAGMA user_version').get() as { user_version: number } | undefined;
  const version = Number(row?.user_version ?? 0);
  if (version !== SCHEMA_VERSION) {
    db.close();
    throw new DbUnavailableError(
      'DB_VERSION',
      `Database ${path} has version ${version}, this app needs version ${SCHEMA_VERSION}. Move the old file aside and restart Grit.`,
    );
  }
  return db;
}

// Why Grit would refuse this file, or null if Grit can use it (missing, empty, or the current version).
// Opens read-only and changes nothing. Used by the launcher before it starts Grit.
export function staleDbReason(path: string = dbPath()): string | null {
  if (!existsSync(/*turbopackIgnore: true*/ path)) return null;
  let db: DatabaseSync | undefined;
  try {
    db = new DatabaseSync(path, { readOnly: true });
    db.prepare('PRAGMA schema_version').get(); // fails here on a file that is not SQLite
  } catch (e) {
    db?.close();
    return `${path} is not a Grit database (${e instanceof Error ? e.message : String(e)}).`;
  }
  try {
    const version = Number((db!.prepare('PRAGMA user_version').get() as { user_version: number }).user_version);
    const tables = Number((db!.prepare("SELECT count(*) AS n FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").get() as { n: number }).n);
    if (version === SCHEMA_VERSION || (version === 0 && tables === 0)) return null;
    return version === 0
      ? `${path} is a database from an older Grit (before schema versions).`
      : `${path} has schema version ${version}; this Grit needs version ${SCHEMA_VERSION}.`;
  } finally {
    db.close();
  }
}

// Renames the database and its WAL/SHM files to <name>.old-<stamp>, never deletes. Returns the new name.
export function moveDbAside(path: string, now: Date = new Date()): string {
  const stamp = now.toISOString().replace(/[-:]/g, '').replace('T', '-').slice(0, 15);
  const target = `${path}.old-${stamp}`;
  if (existsSync(target)) throw new Error(`${target} already exists`);
  renameSync(path, target);
  for (const ext of ['-wal', '-shm']) if (existsSync(path + ext)) renameSync(path + ext, target + ext);
  return target;
}

// One shared connection per server process (kept across hot reloads in development).
const g = globalThis as unknown as { __gritDb?: DatabaseSync };
export function getDb(): DatabaseSync {
  if (g.__gritDb) {
    try {
      g.__gritDb.prepare('SELECT 1').get();
      return g.__gritDb;
    } catch {
      g.__gritDb = undefined;
    }
  }
  g.__gritDb = openDb();
  return g.__gritDb;
}

type Row = Record<string, string | number | bigint | null | Uint8Array>;

function toIncident(r: Row, lines: string[]): Incident {
  return {
    id: String(r.id),
    rev: Number(r.rev),
    category: String(r.category),
    source_ip: String(r.source_ip),
    target_user: String(r.target_user),
    count: Number(r.count),
    first_seen: Number(r.first_seen),
    last_seen: Number(r.last_seen),
    severity: Number(r.severity),
    lines,
  };
}

const COLUMNS = 'id, rev, category, source_ip, target_user, count, first_seen, last_seen, severity';

function linesOf(db: DatabaseSync, id: string): string[] {
  const rows = db.prepare('SELECT text FROM incident_lines WHERE incident_id = ? ORDER BY line_no').all(id) as Row[];
  return rows.map((r) => String(r.text));
}

// Newest first, without evidence lines.
export function listIncidents(db: DatabaseSync, limit: number): Incident[] {
  const rows = db.prepare(`SELECT ${COLUMNS} FROM incidents ORDER BY rev DESC LIMIT ?`).all(limit) as Row[];
  return rows.map((r) => toIncident(r, []));
}

// Everything that changed after `rev`, oldest first, with evidence lines.
export function incidentsSince(db: DatabaseSync, rev: number, limit = 100): Incident[] {
  const rows = db.prepare(`SELECT ${COLUMNS} FROM incidents WHERE rev > ? ORDER BY rev ASC LIMIT ?`).all(rev, limit) as Row[];
  return rows.map((r) => toIncident(r, linesOf(db, String(r.id))));
}

// Cursor just before the `count` most recently changed incidents. One incident can use many revs,
// so "newest rev minus count" would skip older incidents.
export function snapshotCursor(db: DatabaseSync, count: number): number {
  const row = db.prepare('SELECT COALESCE(MIN(rev), 1) - 1 AS c FROM (SELECT rev FROM incidents ORDER BY rev DESC LIMIT ?)').get(count) as { c: number };
  return Number(row.c);
}

export function health(db: DatabaseSync, nowMs: number, logFile: string = logPath()): Health {
  const row = db.prepare("SELECT value FROM meta WHERE key = 'grit_heartbeat'").get() as { value: string } | undefined;
  const beat = row ? Number(row.value) : NaN;
  const known = Number.isFinite(beat);
  return {
    db_version: SCHEMA_VERSION,
    grit_alive: known && nowMs - beat < 6000, // Grit writes every 2 s
    grit_heartbeat_ms: known ? beat : null,
    log_path: logFile,
  };
}

export function insertSimulationRun(db: DatabaseSync, scenarioId: string, nowSeconds: number): number {
  const r = db.prepare('INSERT INTO simulation_runs (scenario_id, started_at) VALUES (?, ?)').run(scenarioId, nowSeconds);
  return Number(r.lastInsertRowid);
}
