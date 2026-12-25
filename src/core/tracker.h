#ifndef GRIT_CORE_TRACKER_H
#define GRIT_CORE_TRACKER_H

#include <stdbool.h>
#include <time.h>
#include "types.h"

/*
 * Counts events per source inside a time window and groups them into incidents.
 *
 * One "source" is a (category, source_ip) pair; sudo misuse is local, so there the
 * user name is part of the source too. Two sources never share a count. Each source
 * keeps the times of its recent attempts, and only those inside window_s set the severity.
 *
 * Severity: attempts in the window >= warn is a warning, >= crit is critical. A leaked
 * password is at least a warning. An incident keeps the highest severity it reached,
 * and its count is the total since it opened.
 * A source that is silent for more than quiet_s closes its incident; the next
 * attempt opens a new one. Repeats inside that time update the same incident.
 */

#define TRACKER_SLOTS 64     // fixed table; when full, the least recently seen source is replaced
#define TRACKER_STAMPS 64    // attempt times remembered per source (more than crit)

typedef struct {
    int window_s;   // default 60
    int warn;       // default 5
    int crit;       // default 20
    int quiet_s;    // default 300
} TrackerConfig;

typedef struct {
    bool in_use;
    char category[32];
    char ip[46];
    char user[64];
    char incident_id[32];
    time_t first_seen, last_seen;
    time_t stamps[TRACKER_STAMPS];
    int stamp_count;
    int total;                  // attempts since the incident opened
    IncidentSeverity severity;  // highest reached
    int line_count;
    char lines[INCIDENT_MAX_LINES][INCIDENT_LINE_LEN];
} TrackerSlot;

typedef struct {
    TrackerSlot slots[TRACKER_SLOTS];
    int next_id;
} Tracker;

TrackerConfig tracker_default_config(void);
void tracker_init(Tracker *t);

/*
 * Records `times` equal attempts (one log line) at time `now` and fills `out` with the whole current state
 * of its incident. `redacted_line` must already be redacted. Returns false only
 * on bad arguments.
 */
bool tracker_record(Tracker *t, const TrackerConfig *cfg, const char *category,
                    const char *ip, const char *user, const char *redacted_line,
                    int times, time_t now, Incident *out);

#endif // GRIT_CORE_TRACKER_H
