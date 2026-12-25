// A5 regression tests: secrets are removed before anything is stored or sent.
// Redaction cannot catch everything; these are the formats we promise to catch.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include "core/watcher.h"

static int g_failures = 0;

// The secret must be gone and a <REDACTED> marker present.
static void must_hide(const char *input, const char *secret) {
    char out[1024];
    redact_sensitive_data(input, out, sizeof out);
    if (strstr(out, secret) == NULL && strstr(out, "<REDACTED>") != NULL) {
        printf("  [PASS] hides '%s' in: %.60s\n", secret, input);
    } else {
        printf("  [FAIL] '%s' still visible: %s\n", secret, out);
        g_failures++;
    }
}

// Ordinary text must come through unchanged.
static void must_keep(const char *input) {
    char out[1024];
    redact_sensitive_data(input, out, sizeof out);
    if (strcmp(out, input) == 0) {
        printf("  [PASS] unchanged: %.70s\n", input);
    } else {
        printf("  [FAIL] damaged: %s -> %s\n", input, out);
        g_failures++;
    }
}

int main(void) {
    printf("[TEST] Secret redaction (A5)\n");

    must_hide("app: password=hunter2 ok", "hunter2");
    must_hide("app: password: hunter2 ok", "hunter2");
    must_hide("app: PASSWORD=hunter2", "hunter2");
    must_hide("app: passwd=hunter2", "hunter2");
    must_hide("app: pwd=hunter2", "hunter2");
    must_hide("app: the password is hunter2 today", "hunter2");
    must_hide("app: {\"password\": \"hunter2\"}", "hunter2");
    must_hide("app: {\"password\":\"hunter2\",\"user\":\"a\"}", "hunter2");
    must_hide("app: password=\"two words\" end", "words");
    must_hide("app: password='two words' end", "words");
    must_hide("app: token=abcd1234secret", "abcd1234secret");
    must_hide("app: TOKEN: abcd1234secret", "abcd1234secret");
    must_hide("app: api_key=AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP");
    must_hide("app: api-key: s3cr3tvalue", "s3cr3tvalue");
    must_hide("app: apikey=s3cr3tvalue", "s3cr3tvalue");
    must_hide("app: secret=s3cr3tvalue", "s3cr3tvalue");
    must_hide("app: {\"api_key\": \"s3cr3tvalue\"}", "s3cr3tvalue");
    must_hide("app: Authorization: Bearer abc123.def456.ghi789", "abc123");
    must_hide("app: Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz");
    must_hide("app: sent header bearer abc123token", "abc123token");
    must_hide("app: GET https://alice:s3cret@example.com/x", "s3cret");
    must_hide("app: dsn postgres://admin:p4ssw0rd@db.local/app", "p4ssw0rd");
    must_hide("app: jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "eyJhbGci");
    must_hide("app: key AKIAIOSFODNN7EXAMPLE leaked", "AKIAIOSFODNN7EXAMPLE");
    must_hide("-----BEGIN OPENSSH PRIVATE KEY----- b3BlbnNzaC1rZXk= -----END OPENSSH PRIVATE KEY-----", "b3BlbnNzaC1rZXk");
    must_hide("err: -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0secret==\n-----END RSA PRIVATE KEY----- tail", "MIIEowIBAAKCAQEA0secret");

    // Normal log lines must survive, so evidence stays readable.
    must_keep("Dec 16 10:00:00 host sshd[1]: Failed password for root from 203.0.113.1 port 22 ssh2");
    must_keep("Dec 16 10:00:00 host sshd[1]: Failed password for invalid user admin from 203.0.113.1 port 22 ssh2");
    must_keep("Dec 16 10:00:00 host sshd[1]: Accepted publickey for alice from 203.0.113.4 port 22 ssh2");
    must_keep("Dec 16 10:00:00 host sudo: pam_unix(sudo:auth): authentication failure; logname=alice uid=1001 euid=0 tty=/dev/pts/1 ruser=alice rhost= user=root");
    must_keep("Dec 16 10:00:00 host cron[7]: session opened for user root");

    // sudo's working directory is not a password; a real one on the same line still goes.
    must_keep("Dec 16 10:00:00 host sudo[4]: alice : TTY=pts/1 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/pacman -Syu");
    must_keep("Dec 16 10:00:00 host sudo[4]: alice : PWD=/home/alice ; USER=root ; COMMAND=/bin/ls");
    must_hide("host sudo[4]: alice : TTY=pts/1 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/x --password=hunter2", "hunter2");
    must_hide("app: Uid=sa;PWD=/hunter2", "hunter2");

    // Multi-line private keys arriving one line at a time (how a log is read).
    {
        RedactState st = {0};
        char out[1024];
        const char *lines[] = {
            "app: loaded key -----BEGIN RSA PRIVATE KEY-----",
            "MIIEowIBAAKCAQEA0line1secret",
            "line2secretdata==",
            "-----END RSA PRIVATE KEY----- done",
            "ordinary line after the key",
        };
        int flags[5];
        bool leaked = false;
        for (int i = 0; i < 5; i++) {
            flags[i] = redact_line_stateful(lines[i], out, sizeof out, &st);
            if (strstr(out, "line1secret") || strstr(out, "line2secret") || strstr(out, "MIIEow")) leaked = true;
        }
        bool shape = (flags[0] & REDACT_CHANGED) && !(flags[0] & REDACT_CONTINUATION) &&
                     (flags[1] & REDACT_CONTINUATION) && (flags[2] & REDACT_CONTINUATION) &&
                     (flags[3] & REDACT_CONTINUATION) &&
                     flags[4] == 0;
        if (!leaked && shape) printf("  [PASS] multi-line key redacted line by line, then normal lines pass\n");
        else { printf("  [FAIL] multi-line key: leaked=%d flags=%d,%d,%d,%d,%d\n", leaked, flags[0], flags[1], flags[2], flags[3], flags[4]); g_failures++; }
    }

    // Output never overflows a small buffer.
    {
        char tiny[16];
        redact_sensitive_data("password=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa and more text after it", tiny, sizeof tiny);
        if (strlen(tiny) < sizeof tiny) printf("  [PASS] small output buffer is respected\n");
        else { printf("  [FAIL] small buffer overflow\n"); g_failures++; }
    }

    if (g_failures) { printf("\n%d redaction test(s) FAILED\n", g_failures); return 1; }
    printf("\nAll redaction tests passed.\n");
    return 0;
}
