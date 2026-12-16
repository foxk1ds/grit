#ifndef GRIT_CORE_TRACKER_H
#define GRIT_CORE_TRACKER_H

#include <stdbool.h>
#include <time.h>
#include "types.h"

/*
 * Counts events per source inside a time window and groups them into incidents.
 *
 * One "source" is a (category, source_ip) pair. Each source keeps the times of
 * its recent attempts. An attempt older than window_s no longer counts, so
 * two IPs never share a count and old attempts expire.
 *
 * Severity: count >= warn is a warning, count >= crit is critical.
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
 * Records one event at time `now` and fills `out` with the whole current state
 * of its incident. `redacted_line` must already be redacted. Returns false only
 * on bad arguments.
 */
bool tracker_record(Tracker *t, const TrackerConfig *cfg, const char *category,
                    const char *ip, const char *user, const char *redacted_line,
                    time_t now, Incident *out);

#endif // GRIT_CORE_TRACKER_H
