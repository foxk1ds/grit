# AI Use Declaration (working log)

Tool: Claude (Anthropic), used through Claude Code. Competition rule: AI tools are allowed but must be declared.
The team reviews every change and must be able to explain it. Training and evaluation examples are written by the team, not by AI.

| Date | What AI did | Files | Team review |
|---|---|---|---|
| 2026-12-16 | Audit of Grit and the web app (read-only); wrote failing tests, then fixes for B2 (log tail), B3 (command guard), B4 (SSH parsing) | `src/core/watcher.*`, `src/mentor/command_guard.*`, `tests/test_watcher_tail.c`, `tests/test_log_parser.c`, `tests/test_command_guard.c` | pending |
| 2026-12-16 | Chose and documented the web app base for B1 | `web/docs/B1-merge-decision.md` | pending |
| 2026-12-16 | Stage 2: proposed schema and API (team approved); wrote tracker, redaction, schema v1 and DB code in C, the web routes, SSE stream, security checks, starter scenarios, tests, and the live page | `src/core/tracker.*`, `src/core/watcher.c`, `src/db/*`, `src/main.c`, `tests/*`, web `lib/mentor/*`, `app/api/*`, `app/mentor/page.tsx`, `data/scenarios.json` | pending |
| 2026-12-16 | Fixed `-O2` truncation warnings in the database code; tests compile with `-O2` | `src/db/db.c`, `run.sh` | pending |
| 2026-12-21 | Stage 3 audit (read-only) of both repositories; launch options proposed, team chose the Node launcher | — | pending |
| 2026-12-21 | Stage 3-B: removed `run.sh` (CMake runs all tests; asserts kept in Release); wrote the launcher `npm run app` with old-database check, menu entry, and its test | `CMakeLists.txt`, web `scripts/grit-mentor.mjs`, `lib/mentor/db.ts`, `tests/db-stream.test.ts`, `package.json` | pending |
| 2026-12-21 | Stage 3-C: removed Agent mode (I5) and added the local-only check to chat/models; designed and wrote the one-screen mentor UI | web `app/mentor/page.tsx`, `components/mentor/*`, `app/api/chat`, `app/api/models`, chat components | pending |
| 2026-12-21 | Renamed the web app and launcher to Grit (team request) | web `scripts/grit.mjs`, `package.json`, `app/layout.tsx`, `components/*` | pending |
| 2026-12-21 | Moved the web app into `web/` (own git repository, ignored here) and renamed the remaining web-llm names to Grit (team request) | `.gitignore`, `docs/STAGE2-PROPOSAL.md`, web `scripts/grit.mjs`, `lib/storage.ts`, `app/layout.tsx`, `README.md` | pending |
| 2026-12-21 | Merged the web app repository into `web/` with its full history (`git subtree add`, team request); old repository kept as `~/grit-web-backup` | `.gitignore`, `web/*` | pending |
| 2026-12-25 | Fixed six detection and display errors: sudo `PWD=` taken for a password, severity going down, `message repeated N times` lines, sudo users sharing an incident, leaked password shown as info, old incidents missing after a page reload; added tests | `src/core/*`, `src/db/*`, `tests/*`, web `lib/mentor/db.ts`, `lib/mentor/stream.ts`, `tests/*`, `README.md` | pending |
| 2026-12-21 | Cleanup: one parent-directory helper, removed unused code, `ACHIEVMENT.md`, the duplicate web license and the old banner | `src/*`, `tests/test_watcher_guard.c`, `.gitignore`, `web/LICENSE` | pending |
| 2026-12-21 | Fixed I7: upgraded to Next 16.5.3 and ESLint 9 (`npm audit` reported 0 vulnerabilities) | web `package.json`, `package-lock.json`, `eslint.config.mjs`, `tsconfig.json`, `lib/mentor/db.ts`, `lib/mentor/scenarios.ts` | pending |
| 2026-12-21 | Theme switch icon now follows the theme through CSS | web `app/mentor/page.tsx`, `components/mentor/AttackSidebar.tsx` | pending |
| 2026-12-21 | Simplification review: shared types, fewer re-renders, database check before builds | `src/main.c`, web `app/mentor/page.tsx`, `components/*`, `lib/storage.ts`, `scripts/grit.mjs`, `eslint.config.mjs`, `docs/image.png` | pending |
| 2026-12-21 | Code review fixes: live feed recovers after a 503, attack errors no longer show Grit as offline, a non-SQLite database gets the rename offer; added a test | web `app/mentor/page.tsx`, `lib/mentor/db.ts`, `tests/db-stream.test.ts` | pending |
| 2026-12-25 | Rewrote both READMEs for the current app and added a screenshot | `README.md`, `web/README.md`, `docs/screenshot.jpg` | pending |
| 2026-12-26 | Added the missing entries to this log | `AI_USE.md` | pending |
| 2026-12-29 | Retook the README screenshot from the current app | `docs/screenshot.jpg` | pending |
| 2026-12-31 | Security review fixes: a private-key marker used as an SSH username no longer hides later attacks, secrets in user names are redacted, pictures in model answers are shown as links; `npm audit fix`; tests added | `src/core/watcher.c`, `src/core/watcher.h`, `tests/test_pipeline.c`, web `components/MessageBubble.tsx`, `package-lock.json`, `README.md` | pending |
| 2026-12-31 | Redesigned the incident screen (list plus one open incident with full log lines), shared brand and navigation, security questions as chat examples, larger text and touch targets | web `app/mentor/page.tsx`, `app/globals.css`, `app/icon.svg`, `components/*`, `README.md` | pending |
