// B4 regression tests: log text is hostile. The attacker chooses the SSH
// username, and any local user can write log lines, so the parser must read
// the address from the anchored end of a real sshd line and validate it.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include "core/watcher.h"

static int g_failures = 0;

static void expect(const char *line, bool want_match, EventKind want_kind,
                   const char *want_user, const char *want_ip) {
    ParsedEvent ev;
    bool matched = parse_log_line(line, &ev);
    bool ok = (matched == want_match);
    if (ok && want_match) {
        ok = ev.kind == want_kind &&
             strcmp(ev.user, want_user) == 0 &&
             strcmp(ev.ip, want_ip) == 0;
    }
    if (ok) {
        printf("  [PASS] %.70s\n", line);
    } else {
        printf("  [FAIL] %s\n         got match=%d kind=%d user='%s' ip='%s'\n",
               line, matched, matched ? (int)ev.kind : -1,
               matched ? ev.user : "", matched ? ev.ip : "");
        g_failures++;
    }
}

int main(void) {
    printf("[TEST] Log line parser (B4)\n");

    // Normal sshd lines.
    expect("Dec 16 10:00:00 host sshd[1]: Failed password for root from 203.0.113.4 port 22 ssh2",
           true, EVT_SSH_FAILED_PASSWORD, "root", "203.0.113.4");
    expect("Dec 16 10:00:00 host sshd[1]: Failed password for invalid user admin from 203.0.113.4 port 50000 ssh2",
           true, EVT_SSH_FAILED_PASSWORD, "admin", "203.0.113.4");
    expect("2026-12-16T10:00:00.123+05:00 host sshd-session[77]: Failed password for alice from 2001:db8::1 port 22 ssh2",
           true, EVT_SSH_FAILED_PASSWORD, "alice", "2001:db8::1");

    // The spoof from the audit: the real address is the last one.
    expect("Dec 16 10:00:00 host sshd[1]: Failed password for invalid user x from 8.8.8.8 from 10.6.6.6 port 3 ssh2",
           true, EVT_SSH_FAILED_PASSWORD, "x from 8.8.8.8", "10.6.6.6");
    // Username with spaces and fake "port ... ssh2" text inside it.
    expect("Dec 16 10:00:00 host sshd[1]: Failed password for invalid user a port 1 ssh2 b from 203.0.113.9 port 4 ssh2",
           true, EVT_SSH_FAILED_PASSWORD, "a port 1 ssh2 b", "203.0.113.9");

    // Bad or missing address: still an sshd failure, but never a made-up address.
    expect("Dec 16 10:00:00 host sshd[1]: Failed password for root from not-an-ip port 1 ssh2",
           true, EVT_SSH_FAILED_PASSWORD, "unknown", "unknown");
    expect("Dec 16 10:00:00 host sshd[1]: Failed password for root from 999.1.1.1 port 1 ssh2",
           true, EVT_SSH_FAILED_PASSWORD, "unknown", "unknown");
    expect("Dec 16 10:00:00 host sshd[1]: Failed password for root from 203.0.113.4 port 70000 ssh2",
           true, EVT_SSH_FAILED_PASSWORD, "unknown", "unknown");
    expect("Dec 16 10:00:00 host sshd[1]: Failed password for root port 1 ssh2",
           true, EVT_SSH_FAILED_PASSWORD, "unknown", "unknown");
    expect("Dec 16 10:00:00 host sshd[1]: Failed password for root from 203.0.113.4 port 22 ssh2 trailing junk",
           true, EVT_SSH_FAILED_PASSWORD, "unknown", "unknown");

    // Text inside another program's log entry is not an SSH event.
    expect("Dec 16 10:00:00 host myapp[9]: hello Failed password for root from 198.51.100.1 port 1 ssh2",
           false, EVT_NONE, "", "");
    expect("Dec 16 10:00:00 host myapp[9]: sshd[1]: Failed password for root from 198.51.100.1 port 1 ssh2",
           false, EVT_NONE, "", "");
    expect("Failed password for invalid user hacker from 10.10.14.5 port 44321 ssh2",
           false, EVT_NONE, "", "");

    // sudo / su failures.
    expect("Dec 16 10:00:00 host sudo: pam_unix(sudo:auth): authentication failure; logname=alice uid=1001 euid=0 tty=/dev/pts/1 ruser=alice rhost= user=root",
           true, EVT_SUDO_AUTH_FAILURE, "root", "unknown");
    expect("Dec 16 10:00:00 host sudo[42]: pam_unix(sudo:auth): authentication failure; logname=alice uid=1001 euid=0 tty=/dev/pts/1 ruser=alice rhost=203.0.113.7 user=alice",
           true, EVT_SUDO_AUTH_FAILURE, "alice", "203.0.113.7");
    expect("Dec 16 10:00:00 host myapp[9]: pam_unix(sudo:auth): authentication failure; user=root",
           false, EVT_NONE, "", "");

    // Other sudo failure formats: the student typed the wrong password too often, or is not allowed to use sudo.
    expect("Dec 16 10:00:00 host sudo: alice : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/su",
           true, EVT_SUDO_AUTH_FAILURE, "alice", "unknown");
    expect("Dec 16 10:00:00 host sudo[88]: bob : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/ls",
           true, EVT_SUDO_AUTH_FAILURE, "bob", "unknown");
    expect("Dec 16 10:00:00 host myapp[9]: bob : user NOT in sudoers ; TTY=pts/0",
           false, EVT_NONE, "", "");

    // rsyslog folds repeats into one line; it must count as N attempts.
    const char *folded = "Dec 16 10:00:00 host sshd[1]: message repeated 5 times: [ Failed password for root from 203.0.113.4 port 22 ssh2]";
    expect(folded, true, EVT_SSH_FAILED_PASSWORD, "root", "203.0.113.4");
    ParsedEvent ev;
    parse_log_line(folded, &ev);
    if (ev.times != 5) { printf("  [FAIL] folded line: times=%d, want 5\n", ev.times); g_failures++; }
    expect("Dec 16 10:00:00 host sshd[1]: message repeated 5 times: [ Connection closed by 203.0.113.4 port 22]",
           false, EVT_NONE, "", "");
    expect("Dec 16 10:00:00 host sshd[1]: message repeated 0 times: [ Failed password for root from 203.0.113.4 port 22 ssh2]",
           false, EVT_NONE, "", "");

    // Not events.
    expect("Dec 16 10:00:00 host sshd[1]: Accepted publickey for alice from 203.0.113.4 port 22 ssh2",
           false, EVT_NONE, "", "");
    expect("", false, EVT_NONE, "", "");
    expect("no colon here at all", false, EVT_NONE, "", "");

    if (g_failures) {
        printf("\n%d parser test(s) FAILED\n", g_failures);
        return 1;
    }
    printf("\nAll parser tests passed.\n");
    return 0;
}
