#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <fcntl.h>
#include "core/watcher.h"
#include "db/db.h"

/*
 * Grit: headless log watcher. Reads one log file, redacts secrets, groups
 * attacks into incidents and saves them to SQLite. The web app shows them.
 * It never runs anything it reads.
 */

static volatile sig_atomic_t g_shutdown_requested = 0;
static void handle_signal(int sig) { (void)sig; g_shutdown_requested = 1; }

static void usage(const char *prog) {
    printf("Usage: %s [options] [LOGFILE]\n\n"
           "  LOGFILE        log to watch (default: $GRIT_LOG, else ~/.local/share/grit/demo/auth.log)\n"
           "  --db PATH      database file (default: $GRIT_DB, else ~/.local/share/grit/grit.db)\n"
           "  --window SEC   counting window in seconds (default 60)\n"
           "  --warn N       attempts in the window for a warning (default 5)\n"
           "  --crit N       attempts in the window for critical (default 20)\n"
           "  -h, --help     this text\n", prog);
}

static void on_incident(const Incident *inc, void *user_data) {
    (void)user_data;
    printf("[incident] %s  %s  ip=%s user=%s count=%d severity=%d rev=%lld\n",
           inc->incident_id, inc->category, inc->source_ip, inc->target_user,
           inc->frequency_count, (int)inc->severity, inc->rev);
    fflush(stdout);
}

// Creates the directories above a file path, mode 0700.
static void make_parent_dirs(const char *file) {
    char dir[512];
    snprintf(dir, sizeof(dir), "%s", file);
    for (char *p = dir + 1; *p; p++)
        if (*p == '/') { *p = '\0'; mkdir(dir, 0700); *p = '/'; }
}

static void default_log_path(char *out, size_t max) {
    const char *env = getenv("GRIT_LOG");
    const char *xdg = getenv("XDG_DATA_HOME");
    const char *home = getenv("HOME");
    if (env && env[0]) snprintf(out, max, "%s", env);
    else if (xdg && xdg[0]) snprintf(out, max, "%s/grit/demo/auth.log", xdg);
    else snprintf(out, max, "%s/.local/share/grit/demo/auth.log", home && home[0] ? home : "/tmp");
}

static void write_heartbeat(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    char value[32];
    snprintf(value, sizeof(value), "%lld", (long long)tv.tv_sec * 1000 + tv.tv_usec / 1000);
    grit_db_set_meta("grit_heartbeat", value);
}

int main(int argc, char **argv) {
    const char *db_path = NULL, *log_arg = NULL;
    int window = 0, warn = 0, crit = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) { usage(argv[0]); return 0; }
        else if (!strcmp(argv[i], "--db") && i + 1 < argc) db_path = argv[++i];
        else if (!strcmp(argv[i], "--window") && i + 1 < argc) window = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--warn") && i + 1 < argc) warn = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--crit") && i + 1 < argc) crit = atoi(argv[++i]);
        else if (argv[i][0] != '-' && !log_arg) log_arg = argv[i];
        else { fprintf(stderr, "Unknown option: %s\n", argv[i]); usage(argv[0]); return 2; }
    }
    if (warn > 0 && crit > 0 && warn > crit) { fprintf(stderr, "--warn must not be larger than --crit\n"); return 2; }

    char log_path[512];
    if (log_arg) snprintf(log_path, sizeof(log_path), "%s", log_arg);
    else default_log_path(log_path, sizeof(log_path));

    // The demo log may not exist yet: create it (owner only; other users must not write fake lines).
    if (access(log_path, F_OK) != 0) {
        make_parent_dirs(log_path);
        int fd = open(log_path, O_WRONLY | O_CREAT, 0600);
        if (fd >= 0) close(fd);
    }
    if (access(log_path, R_OK) != 0) {
        fprintf(stderr, "Cannot read %s. On systems that log only to the journal, use a demo log file.\n", log_path);
        return 1;
    }

    if (!grit_db_init(db_path)) {
        fprintf(stderr, "Database error: %s\n", grit_db_last_error());
        return 1;
    }
    watcher_set_thresholds(window, warn, crit);

    WatcherContext watcher;
    if (watcher_init(&watcher, log_path) != 0) { fprintf(stderr, "Cannot start the file watcher.\n"); grit_db_close(); return 1; }
    watcher_register_observer(on_incident, NULL);
    if (watcher_start(&watcher) != 0) { fprintf(stderr, "Cannot watch %s\n", log_path); watcher_destroy(&watcher); grit_db_close(); return 1; }

    struct sigaction sa = { .sa_handler = handle_signal };
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    printf("Grit watching %s (Ctrl+C to stop)\n", log_path);
    fflush(stdout);
    while (!g_shutdown_requested) {
        write_heartbeat();
        sleep(2);      // a signal wakes this early
    }

    printf("\nStopping.\n");
    watcher_stop(&watcher);
    watcher_destroy(&watcher);
    grit_db_close();
    return 0;
}
