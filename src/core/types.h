#ifndef GRIT_CORE_TYPES_H
#define GRIT_CORE_TYPES_H

#include <time.h>
#include <stddef.h>

typedef enum {
    SEV_INFO = 0,
    SEV_WARN,
    SEV_CRIT
} IncidentSeverity;

typedef enum {
    CMD_SAFE = 0,     // Read-only (ss, who, tail of the configured log)
    CMD_CAUTION,      // State-modifying (kill, ufw deny)
    CMD_BLOCKED       // Everything not on the allowlist
} CommandSafety;

// The fixed list of incident categories. The web app grades against these exact strings.
#define CAT_SSH_GUESSING   "ssh_password_guessing"
#define CAT_SUDO_MISUSE    "sudo_misuse"
#define CAT_LEAKED_PASSWORD "leaked_password"

#define INCIDENT_MAX_LINES 10     // evidence lines kept per incident (the first 10 of the burst)
#define INCIDENT_LINE_LEN 512

// One incident: a burst of related events from one source. Repeats raise
// frequency_count instead of creating a new incident.
typedef struct {
    char incident_id[32];     // e.g., "SEC-1704100000-001"
    char category[32];        // one of the CAT_* strings
    char source_ip[46];       // validated IPv4/IPv6 text, or "unknown"
    char target_user[64];
    int frequency_count;      // attempts inside the counting window
    time_t first_seen;
    time_t last_seen;
    IncidentSeverity severity;
    char raw_log_excerpt[INCIDENT_LINE_LEN];            // the newest redacted line
    int line_count;
    char lines[INCIDENT_MAX_LINES][INCIDENT_LINE_LEN];  // redacted evidence lines
    long long rev;            // set by the database when saved
} Incident;

#endif // GRIT_CORE_TYPES_H
