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
static TrackerSlot *find_slot(Tracker *t, const char *category, const char *ip) {
    for (int i = 0; i < TRACKER_SLOTS; i++) {
        TrackerSlot *s = &t->slots[i];
        if (s->in_use && strcmp(s->category, category) == 0 && strcmp(s->ip, ip) == 0) return s;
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
                    time_t now, Incident *out) {
    if (!t || !cfg || !category || !ip || !user || !redacted_line || !out) return false;

    TrackerSlot *s = find_slot(t, category, ip);
    if (s && now - s->last_seen > cfg->quiet_s) {
        open_incident(t, s, category, ip, now);          // quiet too long: new incident
    } else if (!s) {
        s = take_slot(t);
        open_incident(t, s, category, ip, now);
    }

    s->last_seen = now;
    snprintf(s->user, sizeof(s->user), "%.63s", user);

    // Drop attempts older than the window, then add this one.
    int kept = 0;
    for (int i = 0; i < s->stamp_count; i++)
        if (now - s->stamps[i] <= cfg->window_s) s->stamps[kept++] = s->stamps[i];
    if (kept == TRACKER_STAMPS) {                         // full: forget the oldest
        memmove(s->stamps, s->stamps + 1, (TRACKER_STAMPS - 1) * sizeof(time_t));
        kept--;
    }
    s->stamps[kept++] = now;
    s->stamp_count = kept;

    if (s->line_count < INCIDENT_MAX_LINES)
        snprintf(s->lines[s->line_count++], INCIDENT_LINE_LEN, "%s", redacted_line);

    memset(out, 0, sizeof(*out));
    snprintf(out->incident_id, sizeof(out->incident_id), "%s", s->incident_id);
    snprintf(out->category, sizeof(out->category), "%s", s->category);
    snprintf(out->source_ip, sizeof(out->source_ip), "%s", s->ip);
    snprintf(out->target_user, sizeof(out->target_user), "%s", s->user);
    out->frequency_count = s->stamp_count;
    out->first_seen = s->first_seen;
    out->last_seen = s->last_seen;
    out->severity = s->stamp_count >= cfg->crit ? SEV_CRIT : s->stamp_count >= cfg->warn ? SEV_WARN : SEV_INFO;
    snprintf(out->raw_log_excerpt, sizeof(out->raw_log_excerpt), "%s", redacted_line);
    out->line_count = s->line_count;
    for (int i = 0; i < s->line_count; i++)
        snprintf(out->lines[i], INCIDENT_LINE_LEN, "%s", s->lines[i]);
    return true;
}
