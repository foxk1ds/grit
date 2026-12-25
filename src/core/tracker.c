#define _GNU_SOURCE
#include "tracker.h"
#include <stdio.h>
#include <string.h>

TrackerConfig tracker_default_config(void) {
    TrackerConfig c = { .window_s = 60, .warn = 5, .crit = 20, .quiet_s = 300 };
    return c;
}

void tracker_init(Tracker *t) {
    memset(t, 0, sizeof(*t));
}

// Finds the slot for this source, or NULL.
static TrackerSlot *find_slot(Tracker *t, const char *category, const char *ip, const char *user) {
    bool per_user = strcmp(category, CAT_SUDO_MISUSE) == 0;   // sudo has no address: tell users apart
    for (int i = 0; i < TRACKER_SLOTS; i++) {
        TrackerSlot *s = &t->slots[i];
        if (s->in_use && strcmp(s->category, category) == 0 && strcmp(s->ip, ip) == 0 &&
            (!per_user || strncmp(s->user, user, sizeof(s->user) - 1) == 0)) return s;
    }
    return NULL;
}

// A free slot, or the source seen longest ago.
static TrackerSlot *take_slot(Tracker *t) {
    TrackerSlot *oldest = &t->slots[0];
    for (int i = 0; i < TRACKER_SLOTS; i++) {
        if (!t->slots[i].in_use) return &t->slots[i];
        if (t->slots[i].last_seen < oldest->last_seen) oldest = &t->slots[i];
    }
    return oldest;   // shortcut: a replaced source loses its count; raise TRACKER_SLOTS if real traffic needs more sources
}

static void open_incident(Tracker *t, TrackerSlot *s, const char *category, const char *ip, time_t now) {
    memset(s, 0, sizeof(*s));
    s->in_use = true;
    snprintf(s->category, sizeof(s->category), "%s", category);
    snprintf(s->ip, sizeof(s->ip), "%.45s", ip);
    // Counter in the id keeps ids unique even for several incidents in one second.
    snprintf(s->incident_id, sizeof(s->incident_id), "SEC-%ld-%03d", (long)now, ++t->next_id);
    s->first_seen = now;
}

bool tracker_record(Tracker *t, const TrackerConfig *cfg, const char *category,
                    const char *ip, const char *user, const char *redacted_line,
                    int times, time_t now, Incident *out) {
    if (!t || !cfg || !category || !ip || !user || !redacted_line || times < 1 || !out) return false;

    TrackerSlot *s = find_slot(t, category, ip, user);
    if (s && now - s->last_seen > cfg->quiet_s) {
        open_incident(t, s, category, ip, now);          // quiet too long: new incident
    } else if (!s) {
        s = take_slot(t);
        open_incident(t, s, category, ip, now);
    }

    s->last_seen = now;
    snprintf(s->user, sizeof(s->user), "%.63s", user);

    // Drop attempts older than the window, then add the new ones.
    int kept = 0;
    for (int i = 0; i < s->stamp_count; i++)
        if (now - s->stamps[i] <= cfg->window_s) s->stamps[kept++] = s->stamps[i];
    int added = times < TRACKER_STAMPS ? times : TRACKER_STAMPS;
    int overflow = kept + added - TRACKER_STAMPS;
    if (overflow > 0) {                                   // full: forget the oldest
        memmove(s->stamps, s->stamps + overflow, (size_t)(kept - overflow) * sizeof(time_t));
        kept -= overflow;
    }
    for (int i = 0; i < added; i++) s->stamps[kept++] = now;
    s->stamp_count = kept;
    s->total += times;

    IncidentSeverity level = kept >= cfg->crit ? SEV_CRIT : kept >= cfg->warn ? SEV_WARN : SEV_INFO;
    if (level == SEV_INFO && strcmp(category, CAT_LEAKED_PASSWORD) == 0) level = SEV_WARN;   // one leak is enough
    if (level > s->severity) s->severity = level;

    if (s->line_count < INCIDENT_MAX_LINES)
        snprintf(s->lines[s->line_count++], INCIDENT_LINE_LEN, "%s", redacted_line);

    memset(out, 0, sizeof(*out));
    snprintf(out->incident_id, sizeof(out->incident_id), "%s", s->incident_id);
    snprintf(out->category, sizeof(out->category), "%s", s->category);
    snprintf(out->source_ip, sizeof(out->source_ip), "%s", s->ip);
    snprintf(out->target_user, sizeof(out->target_user), "%s", s->user);
    out->frequency_count = s->total;
    out->first_seen = s->first_seen;
    out->last_seen = s->last_seen;
    out->severity = s->severity;
    out->line_count = s->line_count;
    for (int i = 0; i < s->line_count; i++)
        snprintf(out->lines[i], INCIDENT_LINE_LEN, "%s", s->lines[i]);
    return true;
}
