#define _GNU_SOURCE
#include "command_guard.h"
#include <arpa/inet.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Default-deny command checker.
 *
 * A command is only SAFE or CAUTION if ALL of these hold:
 *   1. It is short, plain ASCII, and has none of the shell characters below.
 *   2. Its first word is exactly one of the programs in the table at the bottom.
 *   3. Its options and arguments match that program's own rule.
 * Everything else is BLOCKED. There is no list of "bad" words, so a command
 * we have never thought about cannot slip through.
 */

#define MAX_CMD_LEN 256
#define MAX_ARGS 12
#define MAX_ARG_LEN 128

typedef char Args[MAX_ARGS][MAX_ARG_LEN];

// The only file `tail` may read. Reading arbitrary files can expose secrets.
static char s_log_path[MAX_ARG_LEN] = "/var/log/auth.log";

void command_guard_set_log_path(const char *path) {
    if (!path || path[0] == '\0') path = "/var/log/auth.log";
    snprintf(s_log_path, sizeof(s_log_path), "%s", path);
}

// ---------------------------------------------------------------------------
// Step 1: reject dangerous input before looking at meaning.
// ---------------------------------------------------------------------------

// Characters that give a shell extra powers: chaining, pipes, redirection,
// substitution, grouping, comments, escapes. None is ever needed here.
static const char FORBIDDEN_CHARS[] = ";&|<>`$(){}#\\";

static bool input_is_plain(const char *cmd) {
    size_t len = strlen(cmd);
    if (len == 0 || len > MAX_CMD_LEN) return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)cmd[i];
        // Only printable ASCII and the space: rejects newline, tab, other control
        // characters, and every non-ASCII look-alike letter.
        if (c < 0x20 || c >= 0x7f) return false;
        if (strchr(FORBIDDEN_CHARS, (char)c)) return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Step 2: split into arguments with one strict rule.
// Words are separated by spaces. '...' and "..." group text (quotes are removed).
// An unbalanced quote or an oversized word is a parse failure.
// ---------------------------------------------------------------------------
static bool tokenize(const char *cmd, Args args, int *argc) {
    int n = 0;
    const char *p = cmd;
    while (*p) {
        while (*p == ' ') p++;
        if (*p == '\0') break;
        if (n == MAX_ARGS) return false;

        size_t len = 0;
        while (*p && *p != ' ') {
            if (*p == '\'' || *p == '"') {
                char quote = *p++;
                while (*p && *p != quote) {
                    if (len + 1 >= MAX_ARG_LEN) return false;
                    args[n][len++] = *p++;
                }
                if (*p != quote) return false;   // unbalanced quote
                p++;
            } else {
                if (len + 1 >= MAX_ARG_LEN) return false;
                args[n][len++] = *p++;
            }
        }
        args[n][len] = '\0';
        n++;
    }
    *argc = n;
    return n > 0;
}

// ---------------------------------------------------------------------------
// Small checkers used by the per-program rules.
// ---------------------------------------------------------------------------
static bool is_number(const char *s, long min, long max) {
    if (s[0] == '\0' || strlen(s) > 9) return false;
    for (const char *c = s; *c; c++) if (*c < '0' || *c > '9') return false;
    long v = strtol(s, NULL, 10);
    return v >= min && v <= max;
}

// Letters, digits and . _ @ - only, and not starting with '-'.
static bool is_name(const char *s) {
    if (s[0] == '\0' || s[0] == '-') return false;
    for (const char *c = s; *c; c++) {
        bool ok = (*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') ||
                  (*c >= '0' && *c <= '9') || *c == '.' || *c == '_' || *c == '@' || *c == '-';
        if (!ok) return false;
    }
    return true;
}

static bool is_ip(const char *s) {
    unsigned char buf[sizeof(struct in6_addr)];
    return inet_pton(AF_INET, s, buf) == 1 || inet_pton(AF_INET6, s, buf) == 1;
}

// "-tulpn"-style bundles: a dash followed only by letters from `allowed`.
static bool is_flag_bundle(const char *s, const char *allowed) {
    if (s[0] != '-' || s[1] == '\0') return false;
    for (const char *c = s + 1; *c; c++) if (!strchr(allowed, *c)) return false;
    return true;
}

// ---------------------------------------------------------------------------
// Step 3: one rule per allowed program. a[0] is the program name.
// A rule returns CMD_SAFE, CMD_CAUTION or CMD_BLOCKED for the whole command.
// ---------------------------------------------------------------------------

// ss -tulpn : show sockets. Only the display flags are allowed.
static CommandSafety rule_ss(int argc, Args a) {
    for (int i = 1; i < argc; i++)
        if (!is_flag_bundle(a[i], "tulpnaH46")) return CMD_BLOCKED;
    return CMD_SAFE;
}

// who : no arguments.
static CommandSafety rule_who(int argc, Args a) {
    (void)a;
    return argc == 1 ? CMD_SAFE : CMD_BLOCKED;
}

// last -n 20
static CommandSafety rule_last(int argc, Args a) {
    if (argc == 1) return CMD_SAFE;
    if (argc == 3 && strcmp(a[1], "-n") == 0 && is_number(a[2], 1, 100)) return CMD_SAFE;
    return CMD_BLOCKED;
}

// ps aux | ps -ef
static CommandSafety rule_ps(int argc, Args a) {
    if (argc == 1) return CMD_SAFE;
    if (argc == 2 && (strcmp(a[1], "aux") == 0 || strcmp(a[1], "-ef") == 0)) return CMD_SAFE;
    return CMD_BLOCKED;
}

// tail -n 50 <the configured log file>   (no -f: it would never end)
static CommandSafety rule_tail(int argc, Args a) {
    if (argc != 4) return CMD_BLOCKED;
    if (strcmp(a[1], "-n") != 0 || !is_number(a[2], 1, 1000)) return CMD_BLOCKED;
    return strcmp(a[3], s_log_path) == 0 ? CMD_SAFE : CMD_BLOCKED;
}

// journalctl -u <unit> -n 50 --no-pager   (each option at most once)
static CommandSafety rule_journalctl(int argc, Args a) {
    bool have_unit = false, have_n = false, have_pager = false;
    for (int i = 1; i < argc; i++) {
        if (strcmp(a[i], "-u") == 0 && !have_unit && i + 1 < argc && is_name(a[i + 1])) {
            have_unit = true;
            i++;
        } else if (strcmp(a[i], "-n") == 0 && !have_n && i + 1 < argc && is_number(a[i + 1], 1, 1000)) {
            have_n = true;
            i++;
        } else if (strcmp(a[i], "--no-pager") == 0 && !have_pager) {
            have_pager = true;
        } else {
            return CMD_BLOCKED;
        }
    }
    return CMD_SAFE;
}

// systemctl status <unit>  is read-only; restart/reload/start/stop <unit> change state.
static CommandSafety rule_systemctl(int argc, Args a) {
    if (argc != 3 || !is_name(a[2])) return CMD_BLOCKED;
    if (strcmp(a[1], "status") == 0) return CMD_SAFE;
    const char *changing[] = {"restart", "reload", "start", "stop"};
    for (size_t i = 0; i < sizeof(changing) / sizeof(changing[0]); i++)
        if (strcmp(a[1], changing[i]) == 0) return CMD_CAUTION;
    return CMD_BLOCKED;
}

// ufw status [verbose]  is read-only; ufw deny|allow from <ip> changes the firewall.
// disable, reset, delete and the rest are not in the rule, so they are BLOCKED.
static CommandSafety rule_ufw(int argc, Args a) {
    if (argc >= 2 && strcmp(a[1], "status") == 0) {
        if (argc == 2) return CMD_SAFE;
        if (argc == 3 && (strcmp(a[2], "verbose") == 0 || strcmp(a[2], "numbered") == 0)) return CMD_SAFE;
        return CMD_BLOCKED;
    }
    if (argc == 4 && (strcmp(a[1], "deny") == 0 || strcmp(a[1], "allow") == 0) &&
        strcmp(a[2], "from") == 0 && is_ip(a[3])) {
        return CMD_CAUTION;
    }
    return CMD_BLOCKED;
}

// iptables -L [-n] [-v] | -S : list rules only. -F, -A, -D and the rest are BLOCKED.
static CommandSafety rule_iptables(int argc, Args a) {
    if (argc < 2) return CMD_BLOCKED;
    if (strcmp(a[1], "-S") == 0) return argc == 2 ? CMD_SAFE : CMD_BLOCKED;
    if (strcmp(a[1], "-L") != 0) return CMD_BLOCKED;
    for (int i = 2; i < argc; i++)
        if (strcmp(a[i], "-n") != 0 && strcmp(a[i], "-v") != 0) return CMD_BLOCKED;
    return CMD_SAFE;
}

// kill [-9|-HUP|-TERM|-KILL|-INT] <one pid above 1>
static CommandSafety rule_kill(int argc, Args a) {
    int pid_at = argc - 1;
    if (argc == 3) {
        const char *signals[] = {"-9", "-15", "-1", "-HUP", "-TERM", "-KILL", "-INT"};
        bool known = false;
        for (size_t i = 0; i < sizeof(signals) / sizeof(signals[0]); i++)
            if (strcmp(a[1], signals[i]) == 0) known = true;
        if (!known) return CMD_BLOCKED;
    } else if (argc != 2) {
        return CMD_BLOCKED;
    }
    return is_number(a[pid_at], 2, 4194304) ? CMD_CAUTION : CMD_BLOCKED;
}

// pkill [-HUP|-TERM] <process name>
static CommandSafety rule_pkill(int argc, Args a) {
    int name_at = argc - 1;
    if (argc == 3) {
        if (strcmp(a[1], "-HUP") != 0 && strcmp(a[1], "-TERM") != 0) return CMD_BLOCKED;
    } else if (argc != 2) {
        return CMD_BLOCKED;
    }
    return is_name(a[name_at]) ? CMD_CAUTION : CMD_BLOCKED;
}

// chmod <3 or 4 octal digits> <path>   (no -R; path made of safe characters, not "/")
static CommandSafety rule_chmod(int argc, Args a) {
    if (argc != 3) return CMD_BLOCKED;
    size_t mode_len = strlen(a[1]);
    if (mode_len < 3 || mode_len > 4) return CMD_BLOCKED;
    for (size_t i = 0; i < mode_len; i++)
        if (a[1][i] < '0' || a[1][i] > '7') return CMD_BLOCKED;
    const char *path = a[2];
    if (path[0] == '\0' || strcmp(path, "/") == 0 || strstr(path, "..")) return CMD_BLOCKED;
    for (const char *c = path; *c; c++) {
        bool ok = (*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') ||
                  (*c >= '0' && *c <= '9') || *c == '/' || *c == '.' || *c == '_' || *c == '-' || *c == '~';
        if (!ok) return CMD_BLOCKED;
    }
    return CMD_CAUTION;
}

// passwd -l <user> : lock an account.
static CommandSafety rule_passwd(int argc, Args a) {
    if (argc == 3 && strcmp(a[1], "-l") == 0 && is_name(a[2])) return CMD_CAUTION;
    return CMD_BLOCKED;
}

typedef CommandSafety (*RuleFn)(int argc, Args a);

// The whole allowlist. Anything not named here is BLOCKED. `sudo` is handled
// separately and is never SAFE. cat, awk, sed, find, file and interpreters are
// deliberately absent: reading arbitrary files can expose secrets, and the
// others can run other programs.
static const struct { const char *name; RuleFn rule; } s_programs[] = {
    {"ss", rule_ss},           {"who", rule_who},         {"last", rule_last},
    {"ps", rule_ps},           {"tail", rule_tail},       {"journalctl", rule_journalctl},
    {"systemctl", rule_systemctl}, {"ufw", rule_ufw},     {"iptables", rule_iptables},
    {"kill", rule_kill},       {"pkill", rule_pkill},     {"chmod", rule_chmod},
    {"passwd", rule_passwd},
};

static CommandSafety check_args(int argc, Args a) {
    for (size_t i = 0; i < sizeof(s_programs) / sizeof(s_programs[0]); i++)
        if (strcmp(a[0], s_programs[i].name) == 0) return s_programs[i].rule(argc, a);
    return CMD_BLOCKED;
}

CommandSafety evaluate_command_safety(const char *raw_command) {
    if (!raw_command || !input_is_plain(raw_command)) return CMD_BLOCKED;

    Args args;
    int argc = 0;
    if (!tokenize(raw_command, args, &argc)) return CMD_BLOCKED;

    // "sudo <command>": judge the inner command, then raise SAFE to CAUTION.
    // sudo alone, sudo options, and sudo of a blocked command stay BLOCKED.
    if (strcmp(args[0], "sudo") == 0) {
        if (argc < 2 || strcmp(args[1], "sudo") == 0) return CMD_BLOCKED;
        Args inner;
        for (int i = 1; i < argc; i++) memcpy(inner[i - 1], args[i], MAX_ARG_LEN);
        CommandSafety s = check_args(argc - 1, inner);
        return s == CMD_BLOCKED ? CMD_BLOCKED : CMD_CAUTION;
    }

    return check_args(argc, args);
}

const char *command_safety_to_string(CommandSafety safety) {
    switch (safety) {
        case CMD_SAFE:
            return "SAFE (Read-Only)";
        case CMD_CAUTION:
            return "CAUTION (State-Modifying)";
        case CMD_BLOCKED:
            return "BLOCKED (Destructive)";
        default:
            return "UNKNOWN";
    }
}
