# B1: which side of the broken merge we keep

`afe402e` ("Merge origin/main and resolve UI conflicts") was committed with unresolved
conflict markers in 11 files, and its `npm ci` fails (ESLint 9 vs `eslint-config-next@14`).
Its first parent `147fb7e` installs, type-checks, lints and builds.

**Decision (team, 16 Dec 2026): the mentor app is based on `147fb7e`.**

## Kept: everything in `147fb7e`
Next.js 14, Tailwind 3, ESLint 8, `SettingsModal` (the only settings UI that page.tsx renders),
chat, streaming, stop, saved chats in localStorage, theme, Agent mode (removed later, I5).

## Not carried over from the other side (`4f382d5` via `afe402e`)
| Item | Why not |
|---|---|
| Attachment extraction (`app/api/extract`, `lib/attachments.ts`, `mammoth`, `unpdf`, `xlsx`) | Cut from the mentor build (Appendix D: no unrelated attachments). Also removes the `xlsx` vulnerability (no fix exists). |
| `SettingsDialog`, `SettingsSheet` | Second and third copies of the settings UI. `SettingsModal` is the one that is rendered. |
| `components/ui/*`, `lib/cn.ts`, `docs/design-system.md` | Only used by the other side's redesign. Stage 3 builds one new screen; reuse from git history if useful. |
| Next 16 / Tailwind 4 / ESLint 9 upgrade | Does not install cleanly; no feature needs it. Revisit only with a reason. |
| `package-lock.json.backup`, `s.sh` | Stray files. |

Everything above stays in git history (`git show afe402e`, `git show 4f382d5`).
Upstream branch `origin/ui-redesign-agent-modes` (`9f293b6`) also builds but keeps Agent mode,
which the mentor app removes, so it is not the base.
