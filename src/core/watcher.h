 #ifndef GRIT_CORE_WATCHER_H
#define GRIT_CORE_WATCHER_H

#include <stdatomic.h>
#include <pthread.h>
#include <stddef.h>
#include <stdbool.h>
#include "types.h"

typedef struct {
    atomic_bool is_running;
    int inotify_fd;
    int event_fd;          // Used for instant shutdown signaling
    pthread_t thread_id;
    char target_file[256]; // e.g., "/var/log/auth.log"
} WatcherContext;

// Signatures
int watcher_init(WatcherContext *ctx, const char *filepath);
int watcher_start(WatcherContext *ctx);
void watcher_stop(WatcherContext *ctx); // MUST write to event_fd to break poll()

// Resource teardown for file descriptors
void watcher_destroy(WatcherContext *ctx);

// Security & Redaction Engine
// Strips private keys, cleartext passwords, and JWTs, replacing with <REDACTED>
void redact_sensitive_data(const char *input, char *output, size_t max_len);

// For reading a log line by line: remembers whether we are inside a multi-line private key.
typedef struct {
    bool in_key;
} RedactState;

#define REDACT_CHANGED      1   // something was hidden in this line
#define REDACT_CONTINUATION 2   // line is inside a key that started on an earlier line

// Redacts one line. Returns a bit mask of REDACT_CHANGED / REDACT_CONTINUATION.
int redact_line_stateful(const char *input, char *output, size_t max_len, RedactState *state);

// Counting window and thresholds. Defaults: 60 s window, warning at 5, critical at 20.
void watcher_set_thresholds(int window_s, int warn, int crit);

// Log analysis callback signature
typedef enum {
    EVT_NONE = 0,
    EVT_SSH_FAILED_PASSWORD,
    EVT_SUDO_AUTH_FAILURE
} EventKind;

// One security event read from one log line. Unparsed fields are "unknown".
typedef struct {
    EventKind kind;
    char program[32];   // syslog tag, e.g. "sshd" or "sudo"
    char user[1024];    // full name, not redacted; the tracker cuts it after redaction
    char ip[46];        // validated IPv4/IPv6 text, or "unknown"
    int times;          // 1, or N for a "message repeated N times" line
} ParsedEvent;

/**
 * Parses one complete log line. Log text is hostile: only lines whose syslog
 * tag is the right program count, and the address is read from the anchored
 * end of the sshd message and validated. Returns true if the line is an event.
 */
bool parse_log_line(const char *line, ParsedEvent *out);

typedef void (*IncidentObserverCallback)(const Incident *incident, void *user_data);
void watcher_register_observer(IncidentObserverCallback callback, void *user_data);

#endif // GRIT_CORE_WATCHER_H
