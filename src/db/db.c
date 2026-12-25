#define _GNU_SOURCE
#include "db.h"
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>
#include <pthread.h>

static sqlite3 *s_db = NULL;
static pthread_mutex_t s_db_mutex = PTHREAD_MUTEX_INITIALIZER;
static char s_error[512] = "";

const char *grit_db_last_error(void) { return s_error; }

static void set_error(const char *fmt, const char *a, long b) {
    snprintf(s_error, sizeof(s_error), fmt, a ? a : "", b);
}

// Copy of schema.sql. tests/test_db.c fails if the two differ.
static const char *s_schema_ddl =
    "-- Grit database, schema version 1.\n"
    "-- Source of truth for the tables. db.c embeds an identical copy (tests/test_db.c checks they match).\n"
    "-- One writer per table:\n"
    "--   Grit:       incidents, incident_lines, meta\n"
    "--   web server: simulation_runs, attempts, skills, explanations\n"
    "\n"
    "PRAGMA journal_mode = WAL;\n"
    "PRAGMA user_version = 1;\n"
    "\n"
    "-- One row per burst from one source: (category, source_ip), plus target_user for sudo_misuse.\n"
    "-- Repeats raise count instead of adding rows. severity is the highest level reached.\n"
    "CREATE TABLE incidents (\n"
    "  id          TEXT PRIMARY KEY,\n"
    "  rev         INTEGER NOT NULL UNIQUE,\n"
    "  category    TEXT NOT NULL,\n"
    "  source_ip   TEXT NOT NULL,\n"
    "  target_user TEXT NOT NULL,\n"
    "  count       INTEGER NOT NULL,\n"
    "  first_seen  INTEGER NOT NULL,\n"
    "  last_seen   INTEGER NOT NULL,\n"
    "  severity    INTEGER NOT NULL CHECK (severity IN (0,1,2))\n"
    ");\n"
    "CREATE INDEX incidents_rev ON incidents(rev);\n"
    "\n"
    "-- Redacted evidence, numbered, so feedback can say \"line 3\".\n"
    "CREATE TABLE incident_lines (\n"
    "  incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,\n"
    "  line_no     INTEGER NOT NULL,\n"
    "  text        TEXT NOT NULL,\n"
    "  PRIMARY KEY (incident_id, line_no)\n"
    ");\n"
    "\n"
    "-- schema_version, grit_heartbeat (unix ms, written every 2 s).\n"
    "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);\n"
    "\n"
    "CREATE TABLE simulation_runs (\n"
    "  id INTEGER PRIMARY KEY AUTOINCREMENT,\n"
    "  scenario_id TEXT NOT NULL,\n"
    "  started_at  INTEGER NOT NULL\n"
    ");\n"
    "\n"
    "CREATE TABLE attempts (\n"
    "  id INTEGER PRIMARY KEY AUTOINCREMENT,\n"
    "  scenario_id TEXT NOT NULL,\n"
    "  incident_id TEXT REFERENCES incidents(id) ON DELETE SET NULL,\n"
    "  answer TEXT NOT NULL,\n"
    "  type_correct INTEGER NOT NULL,\n"
    "  evidence_correct INTEGER NOT NULL,\n"
    "  action_correct INTEGER NOT NULL,\n"
    "  hint_count INTEGER NOT NULL DEFAULT 0,\n"
    "  created_at INTEGER NOT NULL\n"
    ");\n"
    "\n"
    "CREATE TABLE skills (\n"
    "  skill TEXT PRIMARY KEY,\n"
    "  score REAL NOT NULL DEFAULT 0,\n"
    "  attempts INTEGER NOT NULL DEFAULT 0,\n"
    "  last_seen_at INTEGER\n"
    ");\n"
    "\n"
    "CREATE TABLE explanations (\n"
    "  attempt_id INTEGER PRIMARY KEY REFERENCES attempts(id) ON DELETE CASCADE,\n"
    "  model_name TEXT NOT NULL,\n"
    "  source TEXT NOT NULL CHECK (source IN ('model','fallback')),\n"
    "  text TEXT NOT NULL,\n"
    "  latency_ms INTEGER\n"
    ");\n"
    "\n"
    "INSERT INTO meta (key, value) VALUES ('schema_version', '1');\n"
    "INSERT INTO skills (skill) VALUES ('ssh_password_guessing'), ('sudo_misuse'), ('leaked_password');\n"
;

// Creates the directories above a file path (mode 0700: they hold log evidence).
void grit_make_parent_dirs(const char *file) {
    char dir[512];
    snprintf(dir, sizeof(dir), "%s", file);
    for (char *p = dir + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(dir, 0700);
            *p = '/';
        }
    }
}

// Same order the web app uses: GRIT_DB, then the XDG data directory.
static void default_db_path(char *out, size_t max) {
    const char *env = getenv("GRIT_DB");
    const char *xdg = getenv("XDG_DATA_HOME");
    const char *home = getenv("HOME");
    if (env && env[0]) snprintf(out, max, "%s", env);
    else if (xdg && xdg[0]) snprintf(out, max, "%s/grit/grit.db", xdg);
    else snprintf(out, max, "%s/.local/share/grit/grit.db", home && home[0] ? home : "/tmp");
}

static long long scalar(sqlite3 *db, const char *sql) {
    sqlite3_stmt *st = NULL;
    long long v = -1;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW)
        v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

bool grit_db_init(const char *custom_path) {
    pthread_mutex_lock(&s_db_mutex);
    if (s_db) { pthread_mutex_unlock(&s_db_mutex); return true; }
    s_error[0] = '\0';

    char path[512];
    if (custom_path && custom_path[0]) snprintf(path, sizeof(path), "%s", custom_path);
    else default_db_path(path, sizeof(path));
    grit_make_parent_dirs(path);

    sqlite3 *db = NULL;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK) {
        set_error("cannot open database %.400s", path, 0);
        sqlite3_close(db);
        pthread_mutex_unlock(&s_db_mutex);
        return false;
    }
    sqlite3_busy_timeout(db, 5000);
    sqlite3_exec(db, "PRAGMA foreign_keys = ON;", NULL, NULL, NULL);

    long long version = scalar(db, "PRAGMA user_version");
    long long tables = scalar(db, "SELECT count(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'");

    if (version == 0 && tables == 0) {
        char *err = NULL;
        if (sqlite3_exec(db, s_schema_ddl, NULL, NULL, &err) != SQLITE_OK) {
            snprintf(s_error, sizeof(s_error), "cannot create schema: %s", err ? err : "unknown error");
            sqlite3_free(err);
            sqlite3_close(db);
            pthread_mutex_unlock(&s_db_mutex);
            return false;
        }
    } else if (version == 0) {
        // Tables from before schema versioning (the old Grit layout). Never touch them.
        set_error("old Grit database at %.400s: move it aside and start again (its data is not used any more)", path, 0);
        sqlite3_close(db);
        pthread_mutex_unlock(&s_db_mutex);
        return false;
    } else if (version != GRIT_DB_VERSION) {
        snprintf(s_error, sizeof(s_error), "database %.300s has version %lld, this Grit understands version %d", path, version, GRIT_DB_VERSION);
        sqlite3_close(db);
        pthread_mutex_unlock(&s_db_mutex);
        return false;
    }

    s_db = db;
    pthread_mutex_unlock(&s_db_mutex);
    return true;
}

void grit_db_close(void) {
    pthread_mutex_lock(&s_db_mutex);
    if (s_db) { sqlite3_close(s_db); s_db = NULL; }
    pthread_mutex_unlock(&s_db_mutex);
}

static bool exec_simple(const char *sql) { return sqlite3_exec(s_db, sql, NULL, NULL, NULL) == SQLITE_OK; }

bool grit_db_save_incident(Incident *inc) {
    if (!inc) return false;
    pthread_mutex_lock(&s_db_mutex);
    if (!s_db) { pthread_mutex_unlock(&s_db_mutex); return false; }

    bool ok = false;
    sqlite3_stmt *st = NULL;
    // IMMEDIATE takes the write lock now, so the rev we read cannot be taken by anyone else.
    if (!exec_simple("BEGIN IMMEDIATE;")) goto done;

    long long rev = scalar(s_db, "SELECT COALESCE(MAX(rev), 0) + 1 FROM incidents");

    // The old row's rev must be free before the update, so the UNIQUE index is never violated.
    const char *upsert =
        "INSERT INTO incidents (id, rev, category, source_ip, target_user, count, first_seen, last_seen, severity) "
        "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) "
        "ON CONFLICT(id) DO UPDATE SET rev=?2, category=?3, source_ip=?4, target_user=?5, "
        "count=?6, first_seen=?7, last_seen=?8, severity=?9;";
    if (sqlite3_prepare_v2(s_db, upsert, -1, &st, NULL) != SQLITE_OK) goto rollback;
    sqlite3_bind_text(st, 1, inc->incident_id, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 2, rev);
    sqlite3_bind_text(st, 3, inc->category, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, inc->source_ip, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 5, inc->target_user, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 6, inc->frequency_count);
    sqlite3_bind_int64(st, 7, (sqlite3_int64)inc->first_seen);
    sqlite3_bind_int64(st, 8, (sqlite3_int64)inc->last_seen);
    sqlite3_bind_int(st, 9, (int)inc->severity);
    if (sqlite3_step(st) != SQLITE_DONE) goto rollback;
    sqlite3_finalize(st);
    st = NULL;

    // Replace the evidence lines.
    sqlite3_prepare_v2(s_db, "DELETE FROM incident_lines WHERE incident_id = ?1;", -1, &st, NULL);
    sqlite3_bind_text(st, 1, inc->incident_id, -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st) != SQLITE_DONE) goto rollback;
    sqlite3_finalize(st);
    st = NULL;

    if (sqlite3_prepare_v2(s_db, "INSERT INTO incident_lines (incident_id, line_no, text) VALUES (?1, ?2, ?3);", -1, &st, NULL) != SQLITE_OK) goto rollback;
    for (int i = 0; i < inc->line_count && i < INCIDENT_MAX_LINES; i++) {
        sqlite3_reset(st);
        sqlite3_bind_text(st, 1, inc->incident_id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(st, 2, i + 1);
        sqlite3_bind_text(st, 3, inc->lines[i], -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) != SQLITE_DONE) goto rollback;
    }
    sqlite3_finalize(st);
    st = NULL;

    if (!exec_simple("COMMIT;")) goto rollback;
    inc->rev = rev;
    ok = true;
    goto done;

rollback:
    sqlite3_finalize(st);
    st = NULL;
    exec_simple("ROLLBACK;");
done:
    sqlite3_finalize(st);
    pthread_mutex_unlock(&s_db_mutex);
    return ok;
}

bool grit_db_set_meta(const char *key, const char *value) {
    if (!key || !value) return false;
    pthread_mutex_lock(&s_db_mutex);
    bool ok = false;
    if (s_db) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(s_db, "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value=?2;", -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_text(st, 1, key, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(st, 2, value, -1, SQLITE_TRANSIENT);
            ok = sqlite3_step(st) == SQLITE_DONE;
        }
        sqlite3_finalize(st);
    }
    pthread_mutex_unlock(&s_db_mutex);
    return ok;
}
