// Schema v1 tests: version check, refusal of old databases, strictly growing
// rev, grouped updates, evidence lines, concurrent readers, and that
// src/db/schema.sql matches the DDL embedded in db.c.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sqlite3.h>
#include "db/db.h"

static int g_failures = 0;
#define CHECK(cond, ...) do { if (cond) { printf("  [PASS] "); } else { printf("  [FAIL] "); g_failures++; } printf(__VA_ARGS__); printf("\n"); } while (0)

static char g_dir[] = "/tmp/grit_db_test_XXXXXX";
static char g_path[600];

static long long query_int(const char *db_path, const char *sql) {
    sqlite3 *db = NULL; sqlite3_stmt *st = NULL; long long v = -1;
    if (sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK &&
        sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW)
        v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st); sqlite3_close(db);
    return v;
}

static void fill(Incident *inc, const char *id, const char *ip, int count) {
    memset(inc, 0, sizeof *inc);
    snprintf(inc->incident_id, sizeof inc->incident_id, "%s", id);
    snprintf(inc->category, sizeof inc->category, "%s", CAT_SSH_GUESSING);
    snprintf(inc->source_ip, sizeof inc->source_ip, "%s", ip);
    snprintf(inc->target_user, sizeof inc->target_user, "bob");
    inc->frequency_count = count; inc->first_seen = 1000; inc->last_seen = 1000 + count;
    inc->severity = SEV_INFO;
    inc->line_count = count < 3 ? count : 3;
    for (int i = 0; i < inc->line_count; i++) snprintf(inc->lines[i], sizeof inc->lines[i], "evidence %d", i + 1);
}

static void *writer(void *arg) {
    (void)arg;
    for (int i = 0; i < 300; i++) { Incident inc; char id[32]; snprintf(id, sizeof id, "W-%03d", i); fill(&inc, id, "203.0.113.3", 1); grit_db_save_incident(&inc); }
    return NULL;
}

int main(void) {
    printf("[TEST] Database schema v1\n");
    if (!mkdtemp(g_dir)) { perror("mkdtemp"); return 2; }

    // Fresh database.
    snprintf(g_path, sizeof g_path, "%s/fresh.db", g_dir);
    CHECK(grit_db_init(g_path), "fresh database initialises");
    CHECK(query_int(g_path, "PRAGMA user_version") == 1, "user_version is 1");
    CHECK(query_int(g_path, "SELECT count(*) FROM sqlite_master WHERE name IN ('incidents','incident_lines','meta','simulation_runs','attempts','skills','explanations')") == 7, "all 7 tables exist");

    // rev grows by one on every save; an update keeps one row and groups lines.
    Incident a, a2, b;
    fill(&a, "SEC-1", "203.0.113.1", 1);   CHECK(grit_db_save_incident(&a) && a.rev == 1, "first save has rev 1 (got %lld)", a.rev);
    fill(&b, "SEC-2", "198.51.100.2", 1);  CHECK(grit_db_save_incident(&b) && b.rev == 2, "second incident has rev 2 (got %lld)", b.rev);
    fill(&a2, "SEC-1", "203.0.113.1", 3);  CHECK(grit_db_save_incident(&a2) && a2.rev == 3, "update of SEC-1 moves it to rev 3 (got %lld)", a2.rev);
    CHECK(query_int(g_path, "SELECT count(*) FROM incidents") == 2, "update did not add a row");
    CHECK(query_int(g_path, "SELECT count FROM incidents WHERE id='SEC-1'") == 3, "count updated to 3");
    CHECK(query_int(g_path, "SELECT count(*) FROM incident_lines WHERE incident_id='SEC-1'") == 3, "3 evidence lines stored, not duplicated");
    CHECK(query_int(g_path, "SELECT count(DISTINCT rev) FROM incidents") == 2, "revs are unique");

    // Heartbeat in meta.
    CHECK(grit_db_set_meta("grit_heartbeat", "12345") && query_int(g_path, "SELECT value FROM meta WHERE key='grit_heartbeat'") == 12345, "heartbeat written to meta");
    grit_db_close();

    // Reopen keeps data.
    CHECK(grit_db_init(g_path) && query_int(g_path, "SELECT count(*) FROM incidents") == 2, "reopen keeps incidents");
    grit_db_close();

    // Old database (the pre-Stage-2 layout) is refused with a clear message, not modified.
    snprintf(g_path, sizeof g_path, "%s/old.db", g_dir);
    {
        sqlite3 *db; sqlite3_open(g_path, &db);
        sqlite3_exec(db, "CREATE TABLE incidents (id TEXT PRIMARY KEY, timestamp INTEGER, severity INTEGER, raw_log TEXT, source_path TEXT, resolved INTEGER); INSERT INTO incidents VALUES ('x',1,1,'l','p',0);", 0, 0, 0);
        sqlite3_close(db);
    }
    CHECK(!grit_db_init(g_path), "old database is refused");
    CHECK(strstr(grit_db_last_error(), "old Grit database") != NULL, "message says: %s", grit_db_last_error());
    CHECK(query_int(g_path, "SELECT count(*) FROM incidents") == 1 && query_int(g_path, "PRAGMA user_version") == 0, "old database left untouched");

    // Unknown future version is refused too.
    snprintf(g_path, sizeof g_path, "%s/future.db", g_dir);
    { sqlite3 *db; sqlite3_open(g_path, &db); sqlite3_exec(db, "PRAGMA user_version=7; CREATE TABLE t(a);", 0, 0, 0); sqlite3_close(db); }
    CHECK(!grit_db_init(g_path) && strstr(grit_db_last_error(), "version 7") != NULL, "unknown version refused: %s", grit_db_last_error());

    // GRIT_DB environment variable selects the file when no path is given.
    snprintf(g_path, sizeof g_path, "%s/env.db", g_dir);
    setenv("GRIT_DB", g_path, 1);
    CHECK(grit_db_init(NULL) && access(g_path, F_OK) == 0, "GRIT_DB picks the database file");
    grit_db_close();
    unsetenv("GRIT_DB");

    // A reader on another connection never sees "database is locked" while Grit writes.
    snprintf(g_path, sizeof g_path, "%s/conc.db", g_dir);
    CHECK(grit_db_init(g_path), "concurrency database initialises");
    pthread_t th; pthread_create(&th, NULL, writer, NULL);
    sqlite3 *reader = NULL; sqlite3_open_v2(g_path, &reader, SQLITE_OPEN_READONLY, NULL);
    sqlite3_busy_timeout(reader, 5000);
    int read_errors = 0, reads = 0; long long last_max = 0; bool went_backwards = false;
    for (int i = 0; i < 400; i++) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(reader, "SELECT COALESCE(MAX(rev),0) FROM incidents", -1, &st, NULL) != SQLITE_OK) { read_errors++; continue; }
        if (sqlite3_step(st) == SQLITE_ROW) { long long m = sqlite3_column_int64(st, 0); if (m < last_max) went_backwards = true; last_max = m; reads++; } else read_errors++;
        sqlite3_finalize(st);
    }
    pthread_join(th, NULL);
    sqlite3_close(reader);
    CHECK(read_errors == 0 && reads == 400, "400 reads during 300 writes: %d errors", read_errors);
    CHECK(!went_backwards, "max(rev) never went backwards for a reader");
    CHECK(query_int(g_path, "SELECT count(*) FROM incidents") == 300 && query_int(g_path, "SELECT max(rev) FROM incidents") == 300, "300 incidents with rev 1..300");
    grit_db_close();

    // schema.sql in Git equals the DDL embedded in db.c.
    {
        snprintf(g_path, sizeof g_path, "%s/embedded.db", g_dir);
        grit_db_init(g_path); grit_db_close();
        char from_file[600]; snprintf(from_file, sizeof from_file, "%s/file.db", g_dir);
        FILE *f = fopen("src/db/schema.sql", "r");
        CHECK(f != NULL, "src/db/schema.sql readable (run tests from the repository root)");
        if (f) {
            static char sql[16384]; size_t n = fread(sql, 1, sizeof sql - 1, f); sql[n] = 0; fclose(f);
            sqlite3 *db; sqlite3_open(from_file, &db);
            char *err = NULL; int rc = sqlite3_exec(db, sql, 0, 0, &err); sqlite3_close(db);
            CHECK(rc == SQLITE_OK, "schema.sql runs by itself (%s)", err ? err : "ok");
            sqlite3 *x, *y; sqlite3_open_v2(g_path, &x, SQLITE_OPEN_READONLY, NULL); sqlite3_open_v2(from_file, &y, SQLITE_OPEN_READONLY, NULL);
            const char *q = "SELECT group_concat(sql, ';') FROM (SELECT sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name)";
            sqlite3_stmt *s1, *s2; sqlite3_prepare_v2(x, q, -1, &s1, NULL); sqlite3_prepare_v2(y, q, -1, &s2, NULL);
            sqlite3_step(s1); sqlite3_step(s2);
            const char *t1 = (const char *)sqlite3_column_text(s1, 0), *t2 = (const char *)sqlite3_column_text(s2, 0);
            CHECK(t1 && t2 && strcmp(t1, t2) == 0, "schema.sql and db.c create identical tables");
            sqlite3_finalize(s1); sqlite3_finalize(s2); sqlite3_close(x); sqlite3_close(y);
            CHECK(query_int(from_file, "PRAGMA user_version") == 1, "schema.sql sets user_version 1");
        }
    }

    if (g_failures) { printf("\n%d db test(s) FAILED\n", g_failures); return 1; }
    printf("\nAll db tests passed.\n");
    return 0;
}
