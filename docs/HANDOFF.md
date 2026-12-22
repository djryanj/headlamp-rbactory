# Handoff

Written 2026-12-21, updated 2026-12-22 for the next Claude session (and for the user reopening the work). Delete or rewrite when stale.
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

- Opening it through VS Code with a fresh build of the devcontainer (the `anthropic.claude-code` extension ID in `devcontainer.json` is from memory).

## Run it in Headlamp

```bash
kind create cluster --name rbactory
kubectl --context kind-rbactory apply -f hack/demo-rbac.yaml
npm run build
mkdir -p /tmp/hl/headlamp-rbactory && cp -r dist/. package.json /tmp/hl/headlamp-rbactory/
kind get kubeconfig --name rbactory --internal > /tmp/hl/kubeconfig
chmod -R a+rX /tmp/hl   # test cluster credentials only
docker run -d --name rbactory-headlamp --network kind -p 4466:4466 \
  -v /tmp/hl/kubeconfig:/kubeconfig:ro \
  -v /tmp/hl/headlamp-rbactory:/headlamp/plugins/headlamp-rbactory:ro \
  ghcr.io/headlamp-k8s/headlamp:latest -kubeconfig /kubeconfig
```

Then open http://localhost:4466/c/kind-rbactory/roles.

## State of the work

Branch `spike/headlamp-port`; `git log --oneline` shows the history.

- The security analysis follows `docs/security-analysis-rules.md`, not the original tool, which is broken. Rule data is in `src/rbac/analysis/catalogue.ts`, evaluation in `analyze.ts`, principals in `src/rbac/graph/principals.ts`, "who can" in `whoCan.ts`, reports in `src/rbac/report/` (rules section 12).
- Views: Risk and Origin columns on the Roles and Role Bindings tables, a "Security findings" details section, a Principals page (F5) and an Access Audit page (F7), both `spike`.
- `docs/parity/FEATURES.md` is the matrix; `node scripts/parity-summary.mjs` counts statuses. `docs/parity/WORKLOG.md` is the log. Update both with every change.
- `.local/headlamp-issue.md` is the upstream issue draft and `.local/screenshots/` has screenshots (both gitignored).

`npm run check:rules` (about ten minutes; needs Docker, kind, kubectl and openssl) creates a cluster, checks the rules' claims (`hack/verify-rules.mjs`) and compares the engine with the authorizer (`hack/compare-rules.mjs`). Run it after any change to the rules or the engine.

## Next steps

1. Post the upstream issue (user's call). The draft and screenshots in `.local/` were redone on 2026-12-22; the bracketed items need the user. It has to say how this relates to the open RBAC visualizer (headlamp #8239, issue #7413).
2. Independent check of the fixes from the fourth review (not yet reviewed).
3. Principal permissions view (F6), after the answer on where this belongs.

## Things to know

- The host's `node_modules/` is a stale Windows install. The container shadows it with a volume, so it is harmless; delete it on the host if it confuses anything.
- `npm ci` reports about 44 audit findings, all in the plugin library's own dependency tree. Not addressed; not ours to fix here.
- The scaffold's lockfile once pinned a wrong integrity hash for `@kinvolk/headlamp-plugin`; it was regenerated and integrity checking stays on. Never bypass it.
- Nothing has been pushed anywhere, and nothing has been posted upstream. Both need the user's say-so.
