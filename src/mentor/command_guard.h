#ifndef GRIT_MENTOR_COMMAND_GUARD_H
#define GRIT_MENTOR_COMMAND_GUARD_H

#include "core/types.h"

/*
 * Default-deny command checker. Parses the command and accepts only known
 * programs with known arguments. Returns:
 *   CMD_SAFE    : read-only (ss, who, last, ps, ufw status, tail -n N <log>, ...)
 *   CMD_CAUTION : known commands that change state (ufw deny from IP, kill PID, ...).
 *                 "sudo <command>" is at best CAUTION.
 *   CMD_BLOCKED : everything else: unknown programs, chaining, pipes, redirection,
 *                 comments, quotes left open, interpreters, odd characters, parse errors.
 * Never executes anything.
 */
CommandSafety evaluate_command_safety(const char *raw_command);

/*
 * Sets the one file `tail -n N <file>` may read. NULL restores /var/log/auth.log.
 * Not thread-safe: call it once at startup.
 */
void command_guard_set_log_path(const char *path);

/*
 * Alias for evaluate_command_safety
 */
static inline CommandSafety command_guard_classify(const char *raw_command) {
    return evaluate_command_safety(raw_command);
}

/*
 * Returns a human-readable safety tier string for UI badges.
 */
const char *command_safety_to_string(CommandSafety safety);

#endif // GRIT_MENTOR_COMMAND_GUARD_H
