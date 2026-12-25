-- Grit database, schema version 1.
-- Source of truth for the tables. db.c embeds an identical copy (tests/test_db.c checks they match).
-- One writer per table:
--   Grit:       incidents, incident_lines, meta
--   web server: simulation_runs, attempts, skills, explanations

PRAGMA journal_mode = WAL;
PRAGMA user_version = 1;

-- One row per burst from one source: (category, source_ip), plus target_user for sudo_misuse.
-- Repeats raise count instead of adding rows. severity is the highest level reached.
CREATE TABLE incidents (
  id          TEXT PRIMARY KEY,
  rev         INTEGER NOT NULL UNIQUE,
  category    TEXT NOT NULL,
  source_ip   TEXT NOT NULL,
  target_user TEXT NOT NULL,
  count       INTEGER NOT NULL,
  first_seen  INTEGER NOT NULL,
  last_seen   INTEGER NOT NULL,
  severity    INTEGER NOT NULL CHECK (severity IN (0,1,2))
);
CREATE INDEX incidents_rev ON incidents(rev);

-- Redacted evidence, numbered, so feedback can say "line 3".
CREATE TABLE incident_lines (
  incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  line_no     INTEGER NOT NULL,
  text        TEXT NOT NULL,
  PRIMARY KEY (incident_id, line_no)
);

-- schema_version, grit_heartbeat (unix ms, written every 2 s).
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE simulation_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scenario_id TEXT NOT NULL,
  started_at  INTEGER NOT NULL
);

CREATE TABLE attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scenario_id TEXT NOT NULL,
  incident_id TEXT REFERENCES incidents(id) ON DELETE SET NULL,
  answer TEXT NOT NULL,
  type_correct INTEGER NOT NULL,
  evidence_correct INTEGER NOT NULL,
  action_correct INTEGER NOT NULL,
  hint_count INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE skills (
  skill TEXT PRIMARY KEY,
  score REAL NOT NULL DEFAULT 0,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_seen_at INTEGER
);

CREATE TABLE explanations (
  attempt_id INTEGER PRIMARY KEY REFERENCES attempts(id) ON DELETE CASCADE,
  model_name TEXT NOT NULL,
  source TEXT NOT NULL CHECK (source IN ('model','fallback')),
  text TEXT NOT NULL,
  latency_ms INTEGER
);

INSERT INTO meta (key, value) VALUES ('schema_version', '1');
INSERT INTO skills (skill) VALUES ('ssh_password_guessing'), ('sudo_misuse'), ('leaked_password');
