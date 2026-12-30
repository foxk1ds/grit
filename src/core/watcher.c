#define _GNU_SOURCE
#include "watcher.h"
#include "tracker.h"
#include "db/db.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/inotify.h>
#include <sys/eventfd.h>
#include <regex.h>
#include <time.h>
#include <libgen.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <pthread.h>
#include <stdbool.h>

// Global observer callback & context (thread-safe synchronization)
static pthread_mutex_t s_observer_mutex = PTHREAD_MUTEX_INITIALIZER;
static IncidentObserverCallback s_observer_cb = NULL;
static void *s_observer_user_data = NULL;

void watcher_register_observer(IncidentObserverCallback callback, void *user_data) {
    pthread_mutex_lock(&s_observer_mutex);
    s_observer_cb = callback;
    s_observer_user_data = user_data;
    pthread_mutex_unlock(&s_observer_mutex);
}

static void notify_incident(const Incident *inc) {
    pthread_mutex_lock(&s_observer_mutex);
    if (s_observer_cb) {
        s_observer_cb(inc, s_observer_user_data);
    }
    pthread_mutex_unlock(&s_observer_mutex);
}

/*
 * Redaction engine (A5)
 *
 * Secrets are removed BEFORE a line is stored, shown or sent to a model.
 * Each pattern below replaces what it matches with "<REDACTED>" (or a version
 * that keeps the harmless punctuation around it).
 *
 * LIMITS: this is pattern matching. It cannot catch a secret that has no
 * recognisable label, a password the user typed into a command, or formats
 * we did not list. Treat it as a safety net, not a guarantee.
 */
typedef struct {
    const char *pattern;
    int cflags;
    const char *replacement;
    regex_t re;
} RedactRule;

// A value is a "quoted string", a 'quoted string', or a run of characters up to a space or separator.
#define VALUE "(\"[^\"]*\"|'[^']*'|[^[:space:];,\"']+)"

static RedactRule s_rules[] = {
    // 1. A private key that starts and ends inside one string.
    {"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^-]*-----END [A-Z0-9 ]*PRIVATE KEY-----", REG_EXTENDED, "<REDACTED>", {0}},
    // 2. password=X, "password": "X", password: 'two words', pwd=X ...
    {"\"?(password|passwd|pwd)\"?[[:space:]]*[=:][[:space:]]*" VALUE, REG_EXTENDED | REG_ICASE, "<REDACTED>", {0}},
    // 3. "the password is X"
    {"(password|passwd|pwd)[[:space:]]+is[[:space:]]+[^[:space:];,]+", REG_EXTENDED | REG_ICASE, "<REDACTED>", {0}},
    // 4. token=X, api_key=X, api-key: X, apikey=X, secret=X, access_key=X (also as JSON keys)
    {"\"?(token|api[_-]?key|secret|access[_-]?key)\"?[[:space:]]*[=:][[:space:]]*" VALUE, REG_EXTENDED | REG_ICASE, "<REDACTED>", {0}},
    // 5. Authorization: Bearer X / Basic X
    {"Authorization[[:space:]]*[=:][[:space:]]*[A-Za-z]+[[:space:]]+[^[:space:]]+", REG_EXTENDED | REG_ICASE, "<REDACTED>", {0}},
    // 6. a bare "bearer X"
    {"bearer[[:space:]]+[A-Za-z0-9._~+/=-]+", REG_EXTENDED | REG_ICASE, "<REDACTED>", {0}},
    // 7. user:password@ inside a URL; keeps "://" and "@" so the host stays readable
    {"://[^/[:space:]@:]+:[^/[:space:]@]+@", REG_EXTENDED, "://<REDACTED>@", {0}},
    // 8. JSON Web Tokens
    {"eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]+", REG_EXTENDED, "<REDACTED>", {0}},
    // 9. AWS access key ids
    {"AKIA[0-9A-Z]{16}", REG_EXTENDED, "<REDACTED>", {0}},
};
#define RULE_COUNT (sizeof(s_rules) / sizeof(s_rules[0]))

static pthread_once_t s_rules_once = PTHREAD_ONCE_INIT;
static void compile_rules(void) {
    for (size_t i = 0; i < RULE_COUNT; i++)
        if (regcomp(&s_rules[i].re, s_rules[i].pattern, s_rules[i].cflags) != 0)
            fprintf(stderr, "[Redaction] bad pattern %zu\n", i);
}

#define REDACT_WORK_MAX 8192

// sudo logs the working directory as " ; PWD=/path" (or " : PWD=/path" without a terminal).
// That is not a password, but it looks like rule 2.
static bool is_sudo_workdir(const char *text, const regmatch_t *m) {
    const char *hit = text + m->rm_so;
    return m->rm_so >= 3 && strncmp(hit, "PWD=/", 5) == 0 &&
           (strncmp(hit - 3, " ; ", 3) == 0 || strncmp(hit - 3, " : ", 3) == 0);
}

// Replaces every match of one rule. Result goes to out (always NUL terminated).
static void apply_rule(RedactRule *rule, const char *in, char *out, size_t out_max) {
    size_t repl_len = strlen(rule->replacement), pos = 0;
    const char *cursor = in;
    regmatch_t m;
    out[0] = '\0';
    while (*cursor && pos + 1 < out_max) {
        // REG_NOTBOL: a later search must not treat the middle of the line as its start.
        if (regexec(&rule->re, cursor, 1, &m, cursor == in ? 0 : REG_NOTBOL) != 0 || m.rm_eo == m.rm_so) {
            size_t rest = strlen(cursor);
            if (pos + rest >= out_max) rest = out_max - pos - 1;
            memcpy(out + pos, cursor, rest);
            pos += rest;
            break;
        }
        bool keep = is_sudo_workdir(cursor, &m);
        size_t prefix = (size_t)(keep ? m.rm_eo : m.rm_so);
        if (pos + prefix >= out_max) prefix = out_max - pos - 1;
        memcpy(out + pos, cursor, prefix);
        pos += prefix;
        if (!keep && pos + repl_len < out_max) {
            memcpy(out + pos, rule->replacement, repl_len);
            pos += repl_len;
        }
        cursor += m.rm_eo;
    }
    out[pos] = '\0';
}

// Runs all rules in order, ping-ponging between two work buffers.
static void apply_all_rules(const char *input, char *output, size_t max_len) {
    pthread_once(&s_rules_once, compile_rules);
    static __thread char buf_a[REDACT_WORK_MAX], buf_b[REDACT_WORK_MAX];
    snprintf(buf_a, sizeof(buf_a), "%s", input);
    char *src = buf_a, *dst = buf_b;
    for (size_t i = 0; i < RULE_COUNT; i++) {
        apply_rule(&s_rules[i], src, dst, REDACT_WORK_MAX);
        char *tmp = src; src = dst; dst = tmp;
    }
    snprintf(output, max_len, "%s", src);
}

void redact_sensitive_data(const char *input, char *output, size_t max_len) {
    if (!input || !output || max_len == 0) return;
    apply_all_rules(input, output, max_len);
}

// A key printed over many lines: the log is read one line at a time, so we
// remember "inside a key" between lines. Every line from BEGIN to END is hidden.
int redact_line_stateful(const char *input, char *output, size_t max_len, RedactState *state) {
    if (!input || !output || max_len == 0 || !state) return 0;
    const char *begin = strstr(input, "-----BEGIN ");
    const char *end = strstr(input, "-----END ");
    bool begin_is_key = begin && strstr(begin, "PRIVATE KEY-----");
    bool end_is_key = end && strstr(end, "PRIVATE KEY-----");

    if (state->in_key) {
        if (end_is_key) state->in_key = false;
        snprintf(output, max_len, "<REDACTED>");
        return REDACT_CHANGED | REDACT_CONTINUATION;
    }
    if (begin_is_key && !end_is_key) {
        // Key starts here and ends on a later line: keep the text before it.
        char head[REDACT_WORK_MAX];
        size_t n = (size_t)(begin - input);
        if (n >= sizeof(head)) n = sizeof(head) - 1;
        memcpy(head, input, n);
        head[n] = '\0';
        char shown[REDACT_WORK_MAX];
        apply_all_rules(head, shown, sizeof(shown));
        snprintf(output, max_len, "%s<REDACTED>", shown);
        state->in_key = true;
        return REDACT_CHANGED;
    }
    apply_all_rules(input, output, max_len);
    return strcmp(input, output) != 0 ? REDACT_CHANGED : 0;
}

// True if text is a valid IPv4 or IPv6 address (checked by inet_pton, not by eye).
static bool is_valid_ip(const char *text) {
    unsigned char addr[sizeof(struct in6_addr)];
    return inet_pton(AF_INET, text, addr) == 1 || inet_pton(AF_INET6, text, addr) == 1;
}

// Copies text up to the next space (or end) of a "key=value" field into out.
static void copy_field_value(const char *value, char *out, size_t out_max) {
    size_t n = strcspn(value, " ");
    if (n >= out_max) n = out_max - 1;
    memcpy(out, value, n);
    out[n] = '\0';
}

// Parses the part of an sshd message after "Failed password for ".
// Expected shape: [invalid user ]<user> from <address> port <number> ssh2
// The username is chosen by the attacker and may contain spaces, "from" or
// "port", so everything is read backwards from the anchored end of the line.
static void parse_ssh_failure(const char *rest, ParsedEvent *out) {
    char buf[1024];
    snprintf(buf, sizeof(buf), "%s", rest);

    size_t len = strlen(buf);
    const char *suffix = " ssh2";
    size_t slen = strlen(suffix);
    if (len < slen || strcmp(buf + len - slen, suffix) != 0) return;
    buf[len - slen] = '\0';

    // buf is now "<user> from <address> port <number>"
    char *last_space = strrchr(buf, ' ');
    if (!last_space) return;
    const char *port_text = last_space + 1;
    *last_space = '\0';                    // buf: "<user> from <address> port"
    len = strlen(buf);
    if (len < 5 || strcmp(buf + len - 5, " port") != 0) return;
    buf[len - 5] = '\0';                   // buf: "<user> from <address>"
    char *end = NULL;
    long port_num = strtol(port_text, &end, 10);
    if (port_text[0] == '\0' || *end != '\0' || port_num < 1 || port_num > 65535) return;

    char *from = NULL;
    for (char *p = strstr(buf, " from "); p; p = strstr(p + 1, " from ")) from = p;
    if (!from) return;
    *from = '\0';
    const char *address = from + strlen(" from ");
    if (!is_valid_ip(address)) return;

    const char *user = buf;
    if (strncmp(user, "invalid user ", 13) == 0) user += 13;
    if (user[0] == '\0') return;
    snprintf(out->ip, sizeof(out->ip), "%.45s", address);
    snprintf(out->user, sizeof(out->user), "%s", user);
}

// rsyslog folds repeats into "message repeated 5 times: [ <message>]".
// Copies the inner message to out and returns the number of repeats, or 0 if msg is not folded.
static int unfold_repeated(const char *msg, char *out, size_t out_max) {
    int times = 0, start = 0;
    if (sscanf(msg, "message repeated %6d times: [ %n", &times, &start) != 1 || start == 0 || times < 1) return 0;
    size_t len = strlen(msg + start);
    if (len == 0 || len >= out_max || msg[start + len - 1] != ']') return 0;
    memcpy(out, msg + start, len - 1);
    out[len - 1] = '\0';
    return times;
}

bool parse_log_line(const char *line, ParsedEvent *out) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    out->times = 1;
    snprintf(out->user, sizeof(out->user), "unknown");
    snprintf(out->ip, sizeof(out->ip), "unknown");
    if (!line) return false;

    // Syslog and "journalctl -o short" lines: "<time> <host> <tag>: <message>".
    // Timestamps contain ':' but never ": ", so the first ": " ends the tag.
    // Text after it is the message, which another program could have written.
    const char *sep = strstr(line, ": ");
    if (!sep) return false;
    const char *tag = sep;
    while (tag > line && tag[-1] != ' ') tag--;
    size_t name_len = strcspn(tag, "[:");
    if (name_len == 0 || name_len >= sizeof(out->program)) return false;
    memcpy(out->program, tag, name_len);
    out->program[name_len] = '\0';
    const char *msg = sep + 2;

    bool from_sshd = strcmp(out->program, "sshd") == 0 || strcmp(out->program, "sshd-session") == 0;
    bool from_sudo = strcmp(out->program, "sudo") == 0 || strcmp(out->program, "su") == 0;

    char inner[4096];
    int repeats = from_sshd || from_sudo ? unfold_repeated(msg, inner, sizeof(inner)) : 0;
    if (repeats > 0) {
        out->times = repeats;
        msg = inner;
    }

    const char *ssh_prefix = "Failed password for ";
    if (from_sshd && strncmp(msg, ssh_prefix, strlen(ssh_prefix)) == 0) {
        out->kind = EVT_SSH_FAILED_PASSWORD;
        parse_ssh_failure(msg + strlen(ssh_prefix), out);
        return true;
    }

    if (from_sudo && (strstr(msg, "authentication failure") || strstr(msg, "FAILED SU") ||
                      strstr(msg, "incorrect password attempt") || strstr(msg, "NOT in sudoers"))) {
        out->kind = EVT_SUDO_AUTH_FAILURE;
        // "alice : 3 incorrect password attempts ; ..." and "bob : user NOT in sudoers ; ..."
        // start with the name of the user who ran sudo.
        const char *colon = strstr(msg, " : ");
        if (colon && colon > msg && (size_t)(colon - msg) < sizeof(out->user) && !memchr(msg, ' ', (size_t)(colon - msg))) {
            memcpy(out->user, msg, (size_t)(colon - msg));
            out->user[colon - msg] = '\0';
        }
        // " user=" with a leading space so "ruser=" does not match.
        const char *user = strstr(msg, " user=");
        if (user) copy_field_value(user + strlen(" user="), out->user, sizeof(out->user));
        if (out->user[0] == '\0') snprintf(out->user, sizeof(out->user), "unknown");
        const char *rhost = strstr(msg, " rhost=");
        if (rhost) {
            char host[sizeof(out->ip)];
            copy_field_value(rhost + strlen(" rhost="), host, sizeof(host));
            if (is_valid_ip(host)) snprintf(out->ip, sizeof(out->ip), "%.45s", host);
        }
        return true;
    }

    return false;
}

// Thresholds shared by all watchers in this process (set before watcher_start).
static TrackerConfig s_tracker_cfg = { .window_s = 60, .warn = 5, .crit = 20, .quiet_s = 300 };
static Tracker s_tracker;
static RedactState s_redact_state;

void watcher_set_thresholds(int window_s, int warn, int crit) {
    if (window_s > 0) s_tracker_cfg.window_s = window_s;
    if (warn > 0) s_tracker_cfg.warn = warn;
    if (crit > 0) s_tracker_cfg.crit = crit;
}

// One complete log line in; zero or one incident update out.
static void parse_and_process_line(const char *line) {
    // 1. Is it a security event? The ORIGINAL line is parsed: redaction could break its fixed shape.
    ParsedEvent ev;
    bool is_event = parse_log_line(line, &ev);

    // 2. Redact. Only redacted text is stored or shown.
    // sshd lines and events never carry a multi-line key, but they do carry a name chosen by the attacker.
    // They get their own state, so the name "-----BEGIN PRIVATE KEY-----" cannot hide the lines after it.
    RedactState line_state = {0};
    bool own_state = is_event || strncmp(ev.program, "sshd", 4) == 0;
    char redacted[INCIDENT_LINE_LEN];
    int flags = redact_line_stateful(line, redacted, sizeof(redacted), own_state ? &line_state : &s_redact_state);
    if (flags & REDACT_CONTINUATION) return;      // inside a multi-line key: hidden, not counted again

    char event_user[sizeof(ev.user)];
    const char *category, *ip, *user;
    if (is_event) {
        category = ev.kind == EVT_SSH_FAILED_PASSWORD ? CAT_SSH_GUESSING : CAT_SUDO_MISUSE;
        ip = ev.ip;
        // The name can hold a secret too (a token pasted at the login prompt).
        redact_line_stateful(ev.user, event_user, sizeof(event_user), &(RedactState){0});
        user = event_user;
    } else if (flags & REDACT_CHANGED) {
        // Any other line that had a secret in it: a password or key written to a log.
        category = CAT_LEAKED_PASSWORD;
        ip = "unknown";
        user = "unknown";
    } else {
        return;
    }

    // 3. Count per source in the time window, group into one incident.
    Incident inc;
    if (!tracker_record(&s_tracker, &s_tracker_cfg, category, ip, user, redacted, ev.times, time(NULL), &inc)) return;

    // 4. Save, then tell listeners.
    grit_db_save_incident(&inc);
    notify_incident(&inc);
}

// Longest log line we parse. A longer line is dropped whole, never split in two.
#define LINE_MAX_BYTES 4096

// State for following one log file, like "tail -F".
typedef struct {
    FILE *fp;
    dev_t dev;              // device + inode identify which file fp is open on
    ino_t ino;
    char line[LINE_MAX_BYTES];
    size_t len;             // bytes of an unfinished line waiting for its '\n'
    bool discarding;        // inside an overlong line: skip until its '\n'
} LogTail;

// Reads every new byte and processes each complete line exactly once.
// An unfinished line stays in t->line until the rest of it arrives.
static void tail_read_new_lines(WatcherContext *ctx, LogTail *t) {
    if (!t->fp) return;

    // Truncated (e.g. "> auth.log")? Start again from the beginning.
    struct stat st;
    if (fstat(fileno(t->fp), &st) == 0 && st.st_size < ftello(t->fp)) {
        fseeko(t->fp, 0, SEEK_SET);
        t->len = 0;
        t->discarding = false;
    }

    // B2: after fread hits end of file once, the stream remembers it and
    // returns nothing more until the flag is cleared.
    clearerr(t->fp);

    char chunk[4096];
    size_t n;
    while (atomic_load(&ctx->is_running) && (n = fread(chunk, 1, sizeof(chunk), t->fp)) > 0) {
        for (size_t i = 0; i < n; i++) {
            char c = chunk[i];
            if (c == '\n') {
                if (!t->discarding && t->len > 0) {
                    if (t->line[t->len - 1] == '\r') t->len--;
                    t->line[t->len] = '\0';
                    parse_and_process_line(t->line);
                }
                t->len = 0;
                t->discarding = false;
            } else if (t->discarding) {
                continue;
            } else if (t->len < sizeof(t->line) - 1) {
                t->line[t->len++] = c;
            } else {
                t->discarding = true;   // shortcut: lines over 4 KiB are ignored, raise LINE_MAX_BYTES if real logs need it
                t->len = 0;
            }
        }
    }
}

// Opens the log if it exists. from_start=false skips old content (first start).
static void tail_open(LogTail *t, const char *path, bool from_start) {
    t->fp = fopen(path, "r");
    t->len = 0;
    t->discarding = false;
    if (!t->fp) return;
    struct stat st;
    if (fstat(fileno(t->fp), &st) == 0) {
        t->dev = st.st_dev;
        t->ino = st.st_ino;
    }
    if (!from_start) fseeko(t->fp, 0, SEEK_END);
}

// Called on every change in the log's directory. Handles rotation: if the path
// now names a different file (or one appeared), finish reading the old file,
// then switch to the new one from its start.
static void tail_sync(WatcherContext *ctx, LogTail *t) {
    struct stat st;
    bool exists = stat(ctx->target_file, &st) == 0;
    bool replaced = exists && (!t->fp || st.st_dev != t->dev || st.st_ino != t->ino);

    if (replaced) {
        tail_read_new_lines(ctx, t);
        if (t->fp) fclose(t->fp);
        tail_open(t, ctx->target_file, true);
    }
    tail_read_new_lines(ctx, t);
}

// Background thread: waits in poll() on inotify (log directory changed) and
// on event_fd (stop requested).
static void *watcher_thread_func(void *arg) {
    WatcherContext *ctx = (WatcherContext *)arg;
    if (!ctx) pthread_exit(NULL);

    LogTail tail = {0};
    tail_open(&tail, ctx->target_file, false);

    struct pollfd fds[2];
    fds[0].fd = ctx->inotify_fd;
    fds[0].events = POLLIN;
    fds[1].fd = ctx->event_fd;
    fds[1].events = POLLIN;

    while (atomic_load(&ctx->is_running)) {
        int ret = poll(fds, 2, -1);
        if (ret < 0) {
            if (errno == EINTR) continue;
            break;
        }

        // Stop requested.
        if (fds[1].revents & (POLLIN | POLLERR | POLLHUP)) {
            uint64_t val = 0;
            ssize_t s = read(ctx->event_fd, &val, sizeof(val));
            (void)s;
            break;
        }

        if (fds[0].revents & (POLLIN | POLLERR | POLLHUP)) {
            // Drain the events; which file changed does not matter, tail_sync
            // checks the log path itself.
            char buffer[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
            while (read(ctx->inotify_fd, buffer, sizeof(buffer)) > 0) {
            }
            tail_sync(ctx, &tail);
        }
    }

    if (tail.fp) fclose(tail.fp);
    pthread_exit(NULL);
    return NULL;
}

int watcher_init(WatcherContext *ctx, const char *filepath) {
    if (!ctx || !filepath) return -1;

    atomic_init(&ctx->is_running, false);
    ctx->thread_id = 0;

    ctx->inotify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (ctx->inotify_fd < 0) {
        return -1;
    }

    ctx->event_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (ctx->event_fd < 0) {
        close(ctx->inotify_fd);
        ctx->inotify_fd = -1;
        return -1;
    }

    strncpy(ctx->target_file, filepath, sizeof(ctx->target_file) - 1);
    ctx->target_file[sizeof(ctx->target_file) - 1] = '\0';

    return 0;
}

int watcher_start(WatcherContext *ctx) {
    if (!ctx) return -1;

    // Check if thread is already running
    if (atomic_load(&ctx->is_running)) {
        return 0;
    }

    // Reinitialize descriptors if previously destroyed
    if (ctx->inotify_fd < 0) {
        ctx->inotify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        if (ctx->inotify_fd < 0) return -1;
    }
    if (ctx->event_fd < 0) {
        ctx->event_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (ctx->event_fd < 0) return -1;
    }

    // Watch the log's directory, not the file: that also reports the file being
    // created, renamed away (rotation) or replaced. A missing directory is an error.
    char dir[sizeof(ctx->target_file)];
    snprintf(dir, sizeof(dir), "%s", ctx->target_file);
    if (inotify_add_watch(ctx->inotify_fd, dirname(dir),
                          IN_MODIFY | IN_CREATE | IN_MOVED_TO | IN_MOVED_FROM | IN_DELETE) < 0) {
        fprintf(stderr, "[Watcher] cannot watch directory of '%s': %s\n", ctx->target_file, strerror(errno));
        return -1;
    }

    // Flush any pending eventfd counter
    uint64_t flush_val = 0;
    ssize_t s = read(ctx->event_fd, &flush_val, sizeof(flush_val));
    (void)s;

    tracker_init(&s_tracker);
    memset(&s_redact_state, 0, sizeof(s_redact_state));
    atomic_store(&ctx->is_running, true);

    int rc = pthread_create(&ctx->thread_id, NULL, watcher_thread_func, ctx);
    if (rc != 0) {
        atomic_store(&ctx->is_running, false);
        return -1;
    }

    return 0;
}

void watcher_stop(WatcherContext *ctx) {
    if (!ctx) return;

    if (!atomic_load(&ctx->is_running)) {
        return;
    }

    // Signal state change
    atomic_store(&ctx->is_running, false);

    // MUST write to event_fd to break poll() with 0ms latency
    uint64_t signal_val = 1;
    ssize_t w = write(ctx->event_fd, &signal_val, sizeof(signal_val));
    (void)w;

    // Await clean thread termination
    if (ctx->thread_id != 0) {
        pthread_join(ctx->thread_id, NULL);
        ctx->thread_id = 0;
    }
}

void watcher_destroy(WatcherContext *ctx) {
    if (!ctx) return;

    watcher_stop(ctx);

    if (ctx->inotify_fd >= 0) {
        close(ctx->inotify_fd);
        ctx->inotify_fd = -1;
    }
    if (ctx->event_fd >= 0) {
        close(ctx->event_fd);
        ctx->event_fd = -1;
    }
}
