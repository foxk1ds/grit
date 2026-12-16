// I1 / A6 regression tests: counting is per source in a time window,
// old attempts expire, and repeated attempts group into one incident.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "core/tracker.h"

static int g_failures = 0;
#define CHECK(cond, ...) do { if (cond) { printf("  [PASS] "); } else { printf("  [FAIL] "); g_failures++; } printf(__VA_ARGS__); printf("\n"); } while (0)

static Tracker t;
static const TrackerConfig cfg = { .window_s = 60, .warn = 5, .crit = 20, .quiet_s = 300 };

static Incident hit(const char *cat, const char *ip, long now, const char *line) {
    Incident out;
    bool ok = tracker_record(&t, &cfg, cat, ip, "bob", line, (time_t)now, &out);
    if (!ok) { printf("  [FAIL] tracker_record returned false\n"); g_failures++; }
    return out;
}

int main(void) {
    printf("[TEST] Per-source counting and grouping (I1/A6)\n");
    long T0 = 1000000;

    // Two IPs do not share a count.
    tracker_init(&t);
    Incident a = hit(CAT_SSH_GUESSING, "203.0.113.1", T0, "line a1");
    Incident b = hit(CAT_SSH_GUESSING, "198.51.100.2", T0 + 1, "line b1");
    CHECK(a.frequency_count == 1 && b.frequency_count == 1, "two IPs each start at 1 (got %d and %d)", a.frequency_count, b.frequency_count);
    CHECK(strcmp(a.incident_id, b.incident_id) != 0, "two IPs get two incidents");
    Incident a2 = hit(CAT_SSH_GUESSING, "203.0.113.1", T0 + 2, "line a2");
    CHECK(a2.frequency_count == 2 && strcmp(a2.incident_id, a.incident_id) == 0, "repeat from IP A groups into the same incident, count 2 (got %d)", a2.frequency_count);

    // Same IP, different category: separate incident.
    Incident s = hit(CAT_SUDO_MISUSE, "203.0.113.1", T0 + 3, "sudo line");
    CHECK(strcmp(s.incident_id, a.incident_id) != 0 && s.frequency_count == 1, "same IP, other category is its own incident");

    // Severity thresholds: 5 in 60 s = warning, 20 = critical.
    tracker_init(&t);
    Incident r;
    for (int i = 1; i <= 25; i++) {
        r = hit(CAT_SSH_GUESSING, "203.0.113.9", T0 + i, "x");
        if (i == 4) CHECK(r.severity == SEV_INFO, "4 attempts: info");
        if (i == 5) CHECK(r.severity == SEV_WARN, "5 attempts: warning");
        if (i == 19) CHECK(r.severity == SEV_WARN, "19 attempts: still warning");
        if (i == 20) CHECK(r.severity == SEV_CRIT, "20 attempts: critical");
    }
    CHECK(r.frequency_count == 25, "25 attempts counted (got %d)", r.frequency_count);

    // Old attempts expire: 10 attempts, then one attempt 61 s later counts only itself.
    tracker_init(&t);
    for (int i = 0; i < 10; i++) hit(CAT_SSH_GUESSING, "203.0.113.5", T0 + i, "x");
    Incident late = hit(CAT_SSH_GUESSING, "203.0.113.5", T0 + 9 + 61, "late");
    CHECK(late.frequency_count == 1, "attempts older than the window expire (got %d)", late.frequency_count);
    CHECK(late.severity == SEV_INFO, "expired attempts no longer raise severity");

    // Window edge: an attempt exactly 60 s old still counts, 61 s old does not.
    tracker_init(&t);
    hit(CAT_SSH_GUESSING, "203.0.113.6", T0, "x");
    Incident edge = hit(CAT_SSH_GUESSING, "203.0.113.6", T0 + 60, "x");
    CHECK(edge.frequency_count == 2, "60 s old still inside the window (got %d)", edge.frequency_count);

    // A burst that stays quiet for quiet_s closes; the next attempt opens a new incident.
    tracker_init(&t);
    Incident first = hit(CAT_SSH_GUESSING, "203.0.113.7", T0, "x");
    Incident same = hit(CAT_SSH_GUESSING, "203.0.113.7", T0 + 300, "x");
    CHECK(strcmp(first.incident_id, same.incident_id) == 0, "quiet for exactly 300 s: same incident");
    Incident next = hit(CAT_SSH_GUESSING, "203.0.113.7", T0 + 300 + 301, "x");
    CHECK(strcmp(first.incident_id, next.incident_id) != 0, "quiet for more than 300 s: new incident");

    // Evidence lines: first 10 kept, in order, numbered by position.
    tracker_init(&t);
    for (int i = 1; i <= 15; i++) {
        char l[32]; snprintf(l, sizeof l, "evidence %d", i);
        r = hit(CAT_SSH_GUESSING, "203.0.113.8", T0 + i, l);
    }
    CHECK(r.line_count == INCIDENT_MAX_LINES, "keeps %d lines (got %d)", INCIDENT_MAX_LINES, r.line_count);
    CHECK(strcmp(r.lines[0], "evidence 1") == 0 && strcmp(r.lines[9], "evidence 10") == 0, "first 10 lines kept in order");

    // Fixed table: more sources than slots must not crash or corrupt counts.
    tracker_init(&t);
    for (int i = 0; i < 500; i++) {
        char ip[32]; snprintf(ip, sizeof ip, "10.0.%d.%d", i / 250, i % 250 + 1);
        r = hit(CAT_SSH_GUESSING, ip, T0 + i, "x");
    }
    CHECK(r.frequency_count == 1, "500 distinct sources with a 64-slot table: no crash, counts stay per source");

    // Distinct incident ids even within one second.
    tracker_init(&t);
    Incident i1 = hit(CAT_SSH_GUESSING, "203.0.113.20", T0, "x");
    Incident i2 = hit(CAT_SSH_GUESSING, "203.0.113.21", T0, "x");
    CHECK(strcmp(i1.incident_id, i2.incident_id) != 0, "ids are unique inside one second");

    if (g_failures) { printf("\n%d tracker test(s) FAILED\n", g_failures); return 1; }
    printf("\nAll tracker tests passed.\n");
    return 0;
}
