# Handoff

Written 2026-12-21 for the next Claude session (and for the user reopening the work). Delete or rewrite when stale.
The earlier session ran on Windows; this one starts in the devcontainer. Session memory does not carry across, so everything needed is here, in `CLAUDE.md` and in `docs/parity/`.

## Reopen

1. Open `headlamp-rbactory/` in VS Code (the folder that contains `.devcontainer/`, not the parent).
2. "Dev Containers: Reopen in Container". First build takes about 4 minutes (image, features, `npm ci`, `kind`).
3. Log in to Claude Code inside the container (it is a fresh environment).
4. Check git identity: `git config user.name` and `git config user.email`. VS Code usually copies the host's; if empty, set it before committing (commits use `-s`).

CLI alternative: `npx @devcontainers/cli up --workspace-folder .`, then `npx @devcontainers/cli exec --workspace-folder . bash`.

## Verified in the container (2026-12-21)

- `npm run tsc`, `lint`, `test` (54 passing) and `build` all pass. The Windows-only `.cmd` failure is gone.
- `/workspaces/k8s-rbactory-frontend` and `-backend` are mounted read-only (a write fails with "Read-only file system").
- Docker-in-Docker works; `kind create cluster` brought up a Kubernetes v1.34 node and `cluster-admin` exists. The test cluster was deleted afterwards.
- The `kind` download is checksum-verified in `post-create.sh`.

## Not verified

- Opening it through VS Code itself (I used the devcontainers CLI). The `anthropic.claude-code` extension ID in `devcontainer.json` is from memory; if VS Code cannot find it, fix or remove that line.
- Port 4466 forwarding (nothing listens there yet).
- Running Headlamp at all.

## State of the work

Branch `spike/headlamp-port`. Commits so far: scaffold + docs, role analysis port (L1, L5), a worklog fix, and the devcontainer with this handoff. `git log --oneline` shows them.

- Done: L1 role security analysis and L5 severity, test-first (`src/rbac/`). Status `ported`, not `parity`.
- `docs/parity/FEATURES.md` is the matrix (60 rows); `node scripts/parity-summary.mjs` counts statuses. `docs/parity/WORKLOG.md` is the log. Update both with every change.
- `.local/headlamp-issue.md` is the upstream issue draft (gitignored, present in the working tree). Bracketed items in it still need confirming before it is posted.

## Next steps, in order

1. **Differential parity for L1.** Run the original `analyzeRoleSecurity` (`../k8s-rbactory-frontend/src/components/RBACVisualizer/utils/securityAnalysis.ts`, read-only; it imports `@/types/security.types`, so alias or copy it into a scratch directory) and the port over the same fixtures, compare, then mark L1 `parity` with the evidence recorded.
2. **Port L2 to L4** (binding, principal, resource-access analysis) the same way: characterization tests first, red, green, mutation check. Extend `IssueDetails` in `src/rbac/types.ts`.
3. **Port L7** (verb classification) and **L15** (the role/binding/subject graph join that the Go backend did). L15 is the performance risk: build a large synthetic fixture.
4. **Data hooks and one page.** Wrap `K8s.ClusterRole`, `Role`, `ClusterRoleBinding`, `RoleBinding` and `ServiceAccount` `.useList()` and feed the pure logic. Register a route and sidebar entry in `src/index.tsx` (keep it thin). MUI and `CommonComponents` only, `useTranslation` for strings, a Storybook story per component.
5. **Screenshot environment.** Untested idea: a `kind` cluster with a few deliberately risky roles and bindings (cluster-admin binding, secrets access, RBAC escalation, wildcard subject), and Headlamp (`ghcr.io/headlamp-k8s/headlamp`) run in Docker on the `kind` network with the built plugin mounted in. Check Headlamp's docs for the exact plugin directory and kubeconfig flags before relying on this; I have not confirmed them.
6. **Screenshot target (the user has not chosen).** Either the principal list with risk badges (F5 + S1, needs L2 and L3) or a risk column on the existing Roles table (S6, cheaper). Recommend S6 first.

## Things to know

- The host's `node_modules/` is a stale Windows install. The container shadows it with a volume, so it is harmless; delete it on the host if it confuses anything.
- `npm ci` reports about 44 audit findings, all in the plugin library's own dependency tree. Not addressed; not ours to fix here.
- The scaffold's lockfile once pinned a wrong integrity hash for `@kinvolk/headlamp-plugin`; it was regenerated and integrity checking stays on. Never bypass it.
- Nothing has been pushed anywhere, and nothing has been posted upstream. Both need the user's say-so.
