# Handoff

Notes for the next session. Rewrite or delete when stale. Last updated 2026-12-23.

## Start

1. Open this folder in VS Code and "Dev Containers: Reopen in Container".
2. Check the git identity (`git config user.name`, `user.email`); commits use `-s`.
3. Read [CLAUDE.md](../CLAUDE.md), then [parity/FEATURES.md](parity/FEATURES.md) and [parity/WORKLOG.md](parity/WORKLOG.md). The [README](../README.md) says how to run the plugin in Headlamp.

Session memory does not carry across a rebuilt container, so anything needed later goes in these files.

## State of the work

Branch `spike/headlamp-port`; `git log --oneline` shows the history. Nothing has been pushed, and nothing has been posted upstream; both need the user's say-so.

- The security analysis follows [security-analysis-rules.md](security-analysis-rules.md), not the original tool, which is broken. Rule data is in `src/rbac/analysis/catalogue.ts`, evaluation in `analyze.ts`, principals in `src/rbac/graph/principals.ts`, "who can" in `whoCan.ts`, reports in `src/rbac/report/`.
- Views: Risk and Origin columns on the Roles and Role Bindings tables, a "Security findings" details section, a Principals page and an Access Audit page with downloadable reports.
- `node scripts/parity-summary.mjs` counts the parity statuses.
- `.local/` (gitignored) holds the upstream issue draft and screenshots.
- Run `npm run check:rules` after any change to the rules or the engine.

## Next steps

1. Post the upstream issue (user's call). Bracketed items in the draft need the user. It has to say how this relates to the open RBAC visualizer (headlamp PR #8239, issue #7413).
2. Independent review of the reports and of the fixes from the fourth review.
3. Possibly: a "leave out built-in" option for reports.
4. Principal permissions view (F6), after the answer on where this belongs.

## Things to know

- `npm ci` reports about 44 audit findings, all in the plugin library's dependency tree. Not addressed; not ours to fix here.
- The scaffold's lockfile once pinned a wrong integrity hash for `@kinvolk/headlamp-plugin`; it was regenerated and integrity checking stays on. Never bypass it.
