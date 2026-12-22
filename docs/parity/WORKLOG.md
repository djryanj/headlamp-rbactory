# Worklog

Newest entry last. Every entry names the feature IDs from `FEATURES.md` it touched and what changed in their status.
Record failures and decisions, not just successes.

## 2026-12-21: Spike start

**Goal:** a plugin branch good enough for screenshots in a real Headlamp, to bring to the upstream plugin-vs-core discussion.

**Done**
- Scaffolded with `npx @kinvolk/headlamp-plugin create` (plugin library 0.14.0). Branch `spike/headlamp-port`.
- Wrote the draft upstream issue to `.local/headlamp-issue.md` (gitignored).
- Wrote `CLAUDE.md` and this parity matrix (`FEATURES.md`).

**Findings**
- The scaffolded `package-lock.json` pinned a stale integrity hash for `@kinvolk/headlamp-plugin@0.14.0`, so `npm install` failed with `EINTEGRITY`. The registry's own metadata and a direct download agreed with each other, so the lockfile was the wrong party. Regenerated the lockfile; integrity checking stays on.
- On Windows with Node 24, `npm run tsc|lint|test` fail with "Problem running ...". Cause: Node 24 refuses to spawn `.cmd` files (`EINVAL`), and the plugin CLI spawns `node_modules\.bin\*.cmd`. Workaround: call `tsc`, `eslint` and `vitest` directly via `npx` (commands in `CLAUDE.md`). Not a plugin bug to fix here; worth a note upstream.
- `K8s.ClusterRole`, `K8s.Role`, `K8s.ClusterRoleBinding`, `K8s.RoleBinding` and `K8s.ServiceAccount` exist in the plugin library. No `SubjectAccessReview` class found yet (to check).
- The original security analysis (`securityAnalysis.ts`) has no unit tests, so L1 to L4 start from characterization tests.

**Status changes:** none yet.
