# AI Use Declaration (working log)

Tool: Claude (Anthropic), used through Claude Code. Competition rule: AI tools are allowed but must be declared.
The team reviews every change and must be able to explain it. Training and evaluation examples are written by the team, not by AI.

| Date | What AI did | Files | Team review |
|---|---|---|---|
| 2026-12-16 | Audit of Grit and web-llm (read-only); wrote failing tests, then fixes for B2 (log tail), B3 (command guard), B4 (SSH parsing) | `src/core/watcher.*`, `src/mentor/command_guard.*`, `tests/test_watcher_tail.c`, `tests/test_log_parser.c`, `tests/test_command_guard.c` | pending |
| 2026-12-16 | Chose and documented the web-llm base for B1 | `web-llm/docs/B1-merge-decision.md` | pending |
