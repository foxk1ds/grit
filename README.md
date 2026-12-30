# Grit

**An offline cybersecurity mentor for Linux.** Grit watches a login log, hides secrets in it,
groups attack attempts into incidents, and shows them live on one screen, where a student
learns to read what happened. Nothing leaves the computer.

<p align="center">
  <img src="docs/banner.png" alt="Grit: an offline cybersecurity mentor for Linux" width="100%">
</p>

## The problem

Every Linux machine connected to the internet receives password-guessing attempts within
minutes. The evidence is in the log files, but to a beginner a log is a wall of text: it is
hard to see which lines belong together, which ones matter, and what to do next. Online tools
that explain logs ask you to upload them, and logs contain user names, addresses and
sometimes passwords.

Grit turns the log into a small number of clear incidents, removes secrets before anything is
stored, and keeps everything on the student's own machine. The mentor (Stage 4) will ask the
student three questions about each incident: what kind of attack it is, which lines prove it,
and what a safe first action would be.

## How it works

```
 log file ──► Grit (C daemon) ──► SQLite database ──► web app (Next.js) ──► browser
 (auth.log)   reads new lines      incidents,          reads incidents,       one screen:
              redacts secrets      evidence lines,     streams changes        status, attacks,
              counts attempts      heartbeat           (Server-Sent Events)   incidents, mentor
              per address                                     │
                                                              ▼
                                                     mentor: local model
                                                     through Ollama (Stage 4)
```

1. **Grit** (`src/`, C23) follows one log file with `inotify`. Every new line is parsed:
   only lines from the right program count (`sshd` for SSH, `sudo` for sudo), and the address
   is validated. Private keys, passwords and tokens become `<REDACTED>` in the line and in the
   user name before anything is stored.
2. The **tracker** counts attempts per (category, address), and per user for sudo. 5 attempts
   within 60 seconds make a warning, 20 make it critical; a leaked password is always at least
   a warning. An incident keeps the highest level it reached. A source that is quiet for
   5 minutes closes its incident.
3. Grit writes each incident and its first 10 evidence lines to **SQLite**
   (`~/.local/share/grit/grit.db`, schema version 1, see `src/db/schema.sql`). Every change gets
   a higher revision number. Grit also writes a heartbeat every 2 seconds.
4. The **web app** (`web/`, Next.js) reads the database. The page receives new and changed
   incidents through Server-Sent Events, using the revision number to resume after a
   reconnect, and shows Grit as offline when the heartbeat is older than 6 seconds.
5. **Attack buttons** append a scripted scenario (`web/data/scenarios.json`) to the demo log.
   Grit reads these lines exactly as it would read a real attack. No process is started.

Grit never runs anything it reads. The command checker in `src/mentor/command_guard.c`
(default deny, tested, not yet connected) is ready for Stage 4, when the mentor suggests
commands.

### Security of the web app

- Serves only `127.0.0.1`, and every API route refuses a request whose `Host` is not local
  (this also blocks DNS rebinding).
- Every request that changes something must carry an `Origin` equal to the `Host`, so other
  websites cannot trigger it.
- Log text is shown only as escaped text, never as HTML.
- Pictures in a model's answer are shown as links, so an answer cannot contact another server
  by itself.
- Data directories are created with mode `0700` and the demo log with `0600`.

## Install

Grit runs on Linux. It needs a C compiler with C23 support, CMake, SQLite headers, and
Node.js 22.5 or newer (the web app uses the built-in `node:sqlite`).

**Arch Linux**

```bash
sudo pacman -S --needed base-devel cmake sqlite nodejs npm
```

**Ubuntu 24.04**

```bash
sudo apt install build-essential cmake pkg-config libsqlite3-dev
```

Ubuntu's own `nodejs` package is too old. Install Node.js 22 or newer from
[nodejs.org](https://nodejs.org/) or with `nvm`.

Then, in the project folder:

```bash
cd web && npm install
```

[Ollama](https://ollama.com/) is optional for now. The chat page (`/`) uses it, and the
mentor will use it in Stage 4.

## Run

One command builds what is missing, starts Grit and the web app, and opens the browser:

```bash
cd web && npm run app
```

The screen opens at `http://127.0.0.1:3000/mentor`. Press an attack button: the incident appears
within a second. Stop everything with **Ctrl+C**, or by closing the terminal window. If either
part stops, the other one is stopped too.

To start Grit from the applications menu instead, add a menu entry once:

```bash
cd web && npm run app -- --install-desktop
```

| Option | Meaning |
|---|---|
| `npm run app -- --rebuild` | Rebuild the web app first (after changing its code). |
| `PORT=3001 npm run app` | Use another port. |
| `GRIT_LOG=/path/to/file.log npm run app` | Watch another log file. The default is `~/.local/share/grit/demo/auth.log`. |
| `GRIT_DB=/path/to/grit.db npm run app` | Use another database file. |
| `GRIT_NO_BROWSER=1 npm run app` | Do not open the browser. |

If the database was made by an older version of Grit, the launcher says so and asks before
renaming it to `grit.db.old-<date>`. It never deletes it.

## Tests

```bash
cmake -S . -B build && cmake --build build && ctest --test-dir build
```

```bash
cd web && npm test && npm run lint && npm run typecheck
```

The C tests cover redaction, log parsing, the tracker, the database, the file watcher, the
whole pipeline and the command checker. Their `assert`s stay active in Release builds. The web
tests cover the request checks, the scenarios file, the database reader, the live stream and
the old-database check.

## Folder structure

```
src/
  main.c                 Grit daemon: arguments, heartbeat, signals
  core/watcher.*         inotify file follower, redaction, log line parser
  core/tracker.*         per-address counting and incidents
  db/db.*, schema.sql    SQLite storage (schema version 1)
  mentor/command_guard.* default-deny command checker for Stage 4
tests/                   C tests (CTest)
web/
  scripts/grit.mjs       one-command launcher (npm run app)
  app/mentor/page.tsx    the incident screen
  app/page.tsx           chat with a local model (Ollama)
  app/api/               health, incidents, live stream, scenarios, simulate, chat, models
  components/mentor/     incident card, attack list, mentor panel
  lib/mentor/            database reader, stream, scenarios, request checks
  data/scenarios.json    attack scenarios written by the team
  tests/                 web tests (node --test)
docs/                    design notes and the screenshot
AI_USE.md                AI Use Declaration (working log)
```

## Limitations

- **Linux only** (`inotify`). Tested on Arch Linux; Ubuntu instructions are not yet tested on
  a clean machine.
- **One log file.** By default Grit watches a demo log. Systems that log only to the systemd
  journal have no `auth.log`; point `GRIT_LOG` at a file that receives the same lines.
- **Three categories:** SSH password guessing, sudo misuse, leaked password. Other attacks are
  not detected.
- **One user, one machine.** The web app serves `127.0.0.1` only and has no login, so other
  accounts on the same computer can open it while it runs.
- **The mentor is not built yet** (Stage 4). The panel shows the questions it will ask.
- Attack scenarios are written by hand and use documentation-only addresses (`203.0.113.0/24`).

## Use of AI

This project was built with help from Claude (Anthropic) through Claude Code, as allowed by
the competition rules. Every AI contribution, the files it touched, and the team's review are
listed in [AI_USE.md](AI_USE.md). Training and evaluation examples for the mentor are written
by the team, not by AI.

## License

GPL-3.0. See [LICENSE](LICENSE).
