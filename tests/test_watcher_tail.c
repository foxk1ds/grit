// B2 regression tests: the log watcher must see every complete line,
// across appends, rotation, truncation, late file creation and long lines.
// Each case appends to a fresh file in a private temp directory and counts
// how many incidents the watcher reports.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <stdatomic.h>
#include "core/watcher.h"

static atomic_int g_events;
static char g_last_ip[64];
static int g_failures = 0;

static void on_incident(const Incident *inc, void *user_data) {
    (void)user_data;
    snprintf(g_last_ip, sizeof(g_last_ip), "%s", inc->source_ip);
    atomic_fetch_add(&g_events, 1);
}

static void append(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) { perror(path); exit(2); }
    if (write(fd, text, strlen(text)) < 0) { perror("write"); exit(2); }
    close(fd);
}

// Waits up to 2 s for the expected count, then a little longer to catch duplicates.
static int wait_for(int expected) {
    for (int i = 0; i < 200 && atomic_load(&g_events) < expected; i++) usleep(10000);
    usleep(150000);
    return atomic_load(&g_events);
}

static void check(const char *name, int got, int want) {
    if (got == want) {
        printf("  [PASS] %s: %d events\n", name, got);
    } else {
        printf("  [FAIL] %s: got %d events, want %d\n", name, got, want);
        g_failures++;
    }
}

#define SSH_LINE(ip) "Dec 16 10:00:00 host sshd[1234]: Failed password for invalid user bob from " ip " port 2222 ssh2\n"

static char g_dir[] = "/tmp/grit_tail_test_XXXXXX";
static WatcherContext g_ctx;

static void path_for(char *out, size_t n, const char *name) {
    snprintf(out, n, "%s/%s", g_dir, name);
}

static void start(const char *path) {
    atomic_store(&g_events, 0);
    g_last_ip[0] = '\0';
    if (watcher_init(&g_ctx, path) != 0 || watcher_start(&g_ctx) != 0) {
        printf("  [FAIL] watcher could not start on %s\n", path);
        exit(1);
    }
    usleep(50000);
}

static void stop(void) {
    watcher_destroy(&g_ctx);
}

int main(void) {
    printf("[TEST] Log watcher tail behaviour (B2)\n");
    if (!mkdtemp(g_dir)) { perror("mkdtemp"); return 2; }
    watcher_register_observer(on_incident, NULL);
    char p[512], p2[600];

    // 1. Ten matching lines appended one at a time.
    path_for(p, sizeof p, "one_by_one.log");
    append(p, "");
    start(p);
    for (int i = 0; i < 10; i++) { append(p, SSH_LINE("203.0.113.5")); usleep(50000); }
    check("10 lines appended one at a time", wait_for(10), 10);
    stop();

    // 2. 1,000 lines in a single write.
    path_for(p, sizeof p, "bulk.log");
    append(p, "");
    start(p);
    {
        static char big[1000 * 128];
        size_t off = 0;
        for (int i = 0; i < 1000; i++)
            off += (size_t)snprintf(big + off, sizeof(big) - off, SSH_LINE("203.0.113.6"));
        append(p, big);
    }
    check("1000 lines in one write", wait_for(1000), 1000);
    stop();

    // 3. Half a line, a pause, then the rest: one complete event.
    path_for(p, sizeof p, "partial.log");
    append(p, "");
    start(p);
    append(p, "Dec 16 10:00:00 host sshd[1234]: Failed password for invalid user bob fr");
    usleep(300000);
    append(p, "om 203.0.113.7 port 2222 ssh2\n");
    check("half line, pause, rest", wait_for(1), 1);
    if (strcmp(g_last_ip, "203.0.113.7") != 0) {
        printf("  [FAIL] partial line produced ip '%s', want 203.0.113.7\n", g_last_ip);
        g_failures++;
    }
    stop();

    // 4. Rotation: rename the log, create a new one, append.
    path_for(p, sizeof p, "rotate.log");
    append(p, "");
    start(p);
    append(p, SSH_LINE("203.0.113.8"));
    wait_for(1);
    snprintf(p2, sizeof p2, "%s.1", p);
    rename(p, p2);
    usleep(100000);
    append(p, SSH_LINE("203.0.113.9"));
    check("rename, new file, append", wait_for(2), 2);
    stop();

    // 5. Truncation: empty the file, then append.
    path_for(p, sizeof p, "truncate.log");
    append(p, "");
    start(p);
    for (int i = 0; i < 5; i++) append(p, SSH_LINE("203.0.113.10"));
    wait_for(5);
    if (truncate(p, 0) != 0) { perror("truncate"); return 2; }
    usleep(100000);
    append(p, SSH_LINE("203.0.113.11"));
    check("truncate then append", wait_for(6), 6);
    stop();

    // 6. File missing at startup, created later.
    path_for(p, sizeof p, "late.log");
    start(p);
    append(p, SSH_LINE("203.0.113.12"));
    check("file created after start", wait_for(1), 1);
    stop();

    // 7. A line longer than the buffer: no crash, no invented event,
    //    and the next normal line is still detected.
    path_for(p, sizeof p, "long.log");
    append(p, "");
    start(p);
    {
        static char huge[20000];
        memset(huge, 'A', sizeof(huge) - 200);
        snprintf(huge + sizeof(huge) - 200, 200, " sshd[1]: Failed password for x from 203.0.113.13 port 1 ssh2\n");
        append(p, huge);
        append(p, SSH_LINE("203.0.113.14"));
    }
    check("overlong line then normal line", wait_for(1), 1);
    if (strcmp(g_last_ip, "203.0.113.14") != 0) {
        printf("  [FAIL] overlong line produced ip '%s', want 203.0.113.14\n", g_last_ip);
        g_failures++;
    }
    stop();

    // 8. Stop while idle and while busy: watcher_stop must return promptly.
    path_for(p, sizeof p, "stop.log");
    append(p, "");
    start(p);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    stop();
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long idle_ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    start(p);
    {
        static char big[5000 * 128];
        size_t off = 0;
        for (int i = 0; i < 5000; i++)
            off += (size_t)snprintf(big + off, sizeof(big) - off, SSH_LINE("203.0.113.15"));
        append(p, big);
    }
    clock_gettime(CLOCK_MONOTONIC, &t0);
    stop();
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long busy_ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    if (idle_ms < 500 && busy_ms < 2000) {
        printf("  [PASS] stop while idle (%ld ms) and while busy (%ld ms)\n", idle_ms, busy_ms);
    } else {
        printf("  [FAIL] stop too slow: idle %ld ms, busy %ld ms\n", idle_ms, busy_ms);
        g_failures++;
    }

    if (g_failures) {
        printf("\n%d watcher test(s) FAILED\n", g_failures);
        return 1;
    }
    printf("\nAll watcher tail tests passed.\n");
    return 0;
}
