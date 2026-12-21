#ifndef GRIT_DB_DB_H
#define GRIT_DB_DB_H

#include <stdbool.h>
#include "core/types.h"

/*
 * Grit's database (schema version 1, see schema.sql).
 * Grit is the only writer of: incidents, incident_lines, meta.
 * Thread safe: every call takes one lock and uses short transactions.
 */

#define GRIT_DB_VERSION 1

/*
 * Opens (or creates) the database. Path order: argument, $GRIT_DB,
 * $XDG_DATA_HOME/grit/grit.db, ~/.local/share/grit/grit.db.
 * Waits up to 5 s for a busy database. Refuses a database of an old or unknown
 * version without changing it; grit_db_last_error() says why.
 */
bool grit_db_init(const char *custom_path);
void grit_db_close(void);
const char *grit_db_last_error(void);

// Creates the directories above a file path, mode 0700.
void grit_make_parent_dirs(const char *file);

/*
 * Inserts the incident, or updates it if the id exists, and replaces its
 * evidence lines, in one transaction. Sets incident->rev to the new revision
 * (one higher than any before), which is how the web app finds what changed.
 */
bool grit_db_save_incident(Incident *incident);

// Writes a row in `meta` (used for the heartbeat).
bool grit_db_set_meta(const char *key, const char *value);

#endif // GRIT_DB_DB_H
