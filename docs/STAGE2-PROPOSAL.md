# Stage 2 proposal: schema and API (needs team approval before any code)

Goal: a simulated attack travels **log file → Grit → SQLite → browser** and appears on screen with no
manual refresh and no model. Facts this is based on (checked, not assumed):

- `grit --headless <log>` already exists (`src/main.c`). It watches one file and saves incidents.
- `src/db/db.c` has WAL but **no busy timeout**. The current schema has no category/IP/user/count columns
  (category is stored in `source_path`) and no version number.
- Node's built-in `node:sqlite` works inside a Next 14 route handler (built and called in a scratch copy: returned `{"a":42}`).
  No new npm dependency. It needs Node 22.5+; this laptop has v26.15.

## 1. Who does what

| Part | Job | Writes these tables |
|---|---|---|
| Grit (C, headless) | Read log, redact, parse, group, save | `incidents`, `incident_lines`, `meta` (heartbeat) |
| web-llm server (Next.js) | Routes, grading, simulation, progress | `simulation_runs`, `attempts`, `skills`, `explanations` |
| Browser | Show and ask | nothing; talks only to the server |

Rule: **one writer per table.** Grit never writes web tables; the server never writes Grit tables.
Grit creates and upgrades the database (the schema lives in `grit/src/db/schema.sql`). The server only
opens it and checks the version.

## 2. Schema (version 1)

```sql
PRAGMA journal_mode = WAL;       -- readers never block the writer
PRAGMA busy_timeout = 5000;      -- wait up to 5 s instead of failing with "database is locked"
PRAGMA user_version = 1;         -- checked by both sides at startup

-- Written by Grit. One row per (category, source_ip) burst; repeats raise count instead of adding rows.
CREATE TABLE incidents (
  id          TEXT PRIMARY KEY,            -- e.g. SEC-1765880000-001
  rev         INTEGER NOT NULL UNIQUE,     -- grows on every insert/update; the browser's "what's new" cursor
  category    TEXT NOT NULL,               -- 'ssh_password_guessing' | 'sudo_misuse' | 'leaked_password' (fixed list)
  source_ip   TEXT NOT NULL,               -- validated address, or 'unknown'
  target_user TEXT NOT NULL,
  count       INTEGER NOT NULL,            -- attempts for this IP inside the window
  first_seen  INTEGER NOT NULL,            -- unix seconds
  last_seen   INTEGER NOT NULL,
  severity    INTEGER NOT NULL CHECK (severity IN (0,1,2))   -- info, warning, critical
);
CREATE INDEX incidents_rev ON incidents(rev);

-- Written by Grit. The redacted evidence, numbered, so feedback can say "line 3".
CREATE TABLE incident_lines (
  incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  line_no     INTEGER NOT NULL,            -- 1..10, keeps the first 10 lines of the burst
  text        TEXT NOT NULL,               -- already redacted
  PRIMARY KEY (incident_id, line_no)
);

-- Written by Grit: schema_version, grit_heartbeat (unix ms, every 2 s) so the UI can say "watcher offline".
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

-- Written by the server: "student pressed Start attack for scenario X at time T".
CREATE TABLE simulation_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scenario_id TEXT NOT NULL,
  started_at  INTEGER NOT NULL
);

-- Written by the server, one row per answer.
CREATE TABLE attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scenario_id TEXT NOT NULL,
  incident_id TEXT REFERENCES incidents(id) ON DELETE SET NULL,
  answer TEXT NOT NULL,
  type_correct INTEGER NOT NULL, evidence_correct INTEGER NOT NULL, action_correct INTEGER NOT NULL,
  hint_count INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE skills (               -- written by the server; exactly 3 rows
  skill TEXT PRIMARY KEY, score REAL NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0, last_seen_at INTEGER
);

CREATE TABLE explanations (         -- written by the server
  attempt_id INTEGER PRIMARY KEY REFERENCES attempts(id) ON DELETE CASCADE,
  model_name TEXT NOT NULL,
  source TEXT NOT NULL CHECK (source IN ('model','fallback')),   -- fallback is labelled and excluded from evaluation (I3)
  text TEXT NOT NULL, latency_ms INTEGER
);
```

Differences from Appendix B, and why:
- **No `scenarios` table.** Scenarios live in one file in Git (`web-llm/data/scenarios.json`): title, skill, correct type,
  evidence rule, safe actions, difficulty, and the canned log lines. The team writes it; a table would only copy it.
  `attempts.scenario_id` is a plain text key into that file.
- **No `incidents.scenario_id`.** A real attack has no scenario. The server joins an incident to the latest
  `simulation_runs` row by time when it grades. Keeps Grit unaware of the training layer.
- **Added `rev`, `incident_lines`, `meta`, `simulation_runs`.** `rev` is how "live" works; lines give numbered evidence.
- Old database: if `user_version` is 0 or the old `incidents.raw_log` column exists, Grit refuses with
  "old Grit database at <path>: move it aside" (the old file holds only demo data). No silent migration.

Concurrency: SQLite allows one writer at a time. Grit and the server write different tables, in transactions
of a few statements, with a 5 s busy timeout. Grit sets `rev = MAX(rev)+1` inside the same transaction, which is safe because Grit is the only writer of `incidents`.

## 3. Grit changes in Stage 2 (C)

1. New schema and version check; busy timeout; one transaction per incident update.
2. **Per-IP counting (I1/A6).** Fixed table of 64 slots (IP + category + timestamps). Window 60 s. Warning at 5, critical at 20,
   both set by `--window`, `--warn`, `--crit`. Entries older than the window drop out. A burst that stays quiet for 5 minutes closes; the next attempt opens a new incident.
3. **Redaction before saving (A5):** add `password is X`, JSON `"password":"X"`, quoted values, `token=`, `api_key=`,
   `Authorization: Bearer`, `user:pass@host`, and multi-line private keys (state kept across lines). Tested with the cases from the audit.
   Redaction cannot catch everything; the README will say so.
4. Fix the two real security bugs found in Stage 0 on paths we keep: none in the watcher; the `llm_client.c` overflow and the
   GTK markup bug only matter if we keep those files (see question 1).

## 4. API (all on 127.0.0.1)

Every route: bind 127.0.0.1 only; reject a request whose `Host`/`Origin` is not the server's own; validate every field by hand
(no new dependency); the browser never sends a prompt, path or command.

| Route | Stage | Does |
|---|---|---|
| `GET /api/health` | 2 | `{db_version, grit_alive, log_path}` from `meta` heartbeat |
| `GET /api/incidents?limit=50` | 2 | newest incidents, no lines |
| `GET /api/incidents/stream` | 2 | Server-Sent Events. Server checks `rev > cursor` every 500 ms; sends `incident` events with the full incident and its lines. Reconnect resumes from `Last-Event-ID`. |
| `POST /api/simulate` `{scenario_id}` | 2 | `scenario_id` must be in the fixed list. Inserts a `simulation_runs` row, then **appends that scenario's canned lines (with fresh timestamps) to the one configured log file** with `fs.appendFile`. No process is started. Returns `{run_id}` |
| `POST /api/attempts` | 4 | grade in code, save, update `skills` |
| `POST /api/explain` | 4 | build the prompt on the server, call Ollama |
| `GET /api/progress` | 4 | skills and next exercise |
| `POST /api/reset` | 3 | "Reset demo": clears web tables and incidents |

Stage 2 screen: one plain page that lists incidents as they arrive (text only, `textContent`, never HTML), with the
Online/Grit-alive indicator. Real interface is Stage 3.

## 5. Done when (Stage 2)

1. Start Grit headless on the demo log and the web server. Press "Start attack". Incident rows appear in the browser within about a second, no refresh.
2. Ten attacks appended one at a time give ten counted attempts in at most one incident per IP; two IPs do not share a count.
3. Kill and restart Grit: old incidents still show; the page shows "watcher offline" while it is down.
4. Tests: schema version check, concurrent read while Grit writes, SSE resume, and a rejected cross-origin request.

## 6. Decisions we need from you

1. **Retire the GTK/Python app** (`src/gui/`, `mentor_*`, XP, `chat_messages` tables)? Web is the only interface in the target design. Recommended: yes; files stay in git history and are removed from the build. If no, we must keep two schemas alive.
2. **`node:sqlite`** (built into Node, no dependency, Node 22.5+) instead of `better-sqlite3` (new native dependency)? Recommended: `node:sqlite`.
3. **Server appends canned lines itself** instead of spawning Grit's C simulator? Recommended: yes (no process spawning from a web route; scenario lines become team-written data in Git).
4. **Scenarios as a JSON file**, not a table? Recommended: yes.
