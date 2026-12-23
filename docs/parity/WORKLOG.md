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

## 2026-12-21: L1 role analysis and L5 severity (first TDD slice)

**Method:** read the original, wrote 54 tests first, ran them red (module not found, the intended failure), implemented, ran green. Then two hand-made mutants (drop `patch` from the modify verbs; ignore the wildcard-all suppression) to confirm the tests catch regressions; both were caught and the code was restored.

**Behaviour deliberately preserved (pinned by tests, may look odd):**
- `apiGroups: [""]` (core group) with `*` resources and verbs counts as cluster-admin equivalent.
- `impersonate` on RBAC resources is **not** reported as privilege escalation by this check.
- A cluster-admin ClusterRole gets both "Cluster Admin Equivalent" and "Cluster-Wide Scope".
- Issue order is the check order, not severity order.
- A "sensitive" finding needs a verb from {get, list, watch, create, update, patch, delete}; `deletecollection` alone on secrets is not sensitive (but is destructive).

**Deviations from the original**
- Three copy-pasted verb-map loops became one helper (`buildResourceVerbMap`). Behaviour identical per tests.
- Removed an unreachable fallback (`['*']` when a wildcard-all rule has empty `apiGroups`): such a rule cannot match the filter.
- Description text: the original's em dash in "(*/*/*)—equivalent" is now a comma.
- Types: the original's 18 issue interfaces are one discriminated union (`IssueDetails`), extended as L2 to L4 are ported. Input type is structural (`RoleLike`), so Headlamp's `ClusterRole.jsonData` satisfies it without conversion.

**Possible original bugs noticed (not changed):** `impersonate` is classed high by the verb classifier (L7, verified at FE `utils/security/verbClassification.ts:40`) but is invisible to this role analysis. Revisit with maintainers' view on what to flag.

**Tooling:** also fixed a test typing slip caught by `tsc` (default parameter inferred as `SecurityLevel`).

**Status changes:** L1 `todo` to `ported`; L5 `todo` to `ported`.

**Next:** differential check against the original code for `parity`; then the data hooks and a first page so there is something to screenshot in a running Headlamp.

## 2026-12-21: Move development into a devcontainer

**Why:** the plugin CLI cannot run its own scripts on Windows with Node 24, and `node_modules` built on Windows is not usable on Linux.

**Done:** `.devcontainer/` modelled on the original's (same `javascript-node:24-trixie` image, kubectl/helm and Docker-in-Docker features), adapted for a plugin:
- Dropped Go, and the bind mount of the host `~/.kube`: the spike uses a `kind` cluster inside the container, so the host's cluster credentials stay out of it.
- Added `kind` v0.30.0, installed by `post-create.sh` with its published sha256 verified.
- `node_modules` is a named volume, so the Windows install cannot leak in; `npm ci` fills it.
- The original frontend and backend are bind-mounted read-only at `/workspaces/k8s-rbactory-{frontend,backend}`, so the `../k8s-rbactory-*` paths in the docs resolve and the originals cannot be modified.

**Verified:** built from scratch with the devcontainers CLI. `npm run tsc|lint|test|build` pass (54 tests), the read-only mounts reject writes, Docker works, and `kind` created and deleted a v1.34 cluster. **Not verified:** opening through VS Code, port forwarding, the `anthropic.claude-code` extension ID.

**Status changes:** none (tooling only). CLAUDE.md and `docs/HANDOFF.md` updated.

## 2026-12-22: S6 risk column, first run in a real Headlamp

**Done:** a Risk column on Headlamp's Roles table (which lists Roles and ClusterRoles, id `headlamp-roles`), built on L1 and L5. Tests written first and seen to fail on the missing modules. The scaffold's "Hello" app bar action is removed. `hack/demo-rbac.yaml` holds deliberately risky fixtures.

**Verified:** `kind` v1.34, `ghcr.io/headlamp-k8s/headlamp:latest` on the `kind` network, built plugin mounted at `/headlamp/plugins/headlamp-rbactory`, driven with a throwaway Playwright install (not a project dependency). Column renders, sorts and shows its tooltip. Text contrast of every level shown is at least 5.0:1 in both themes. Console errors seen were Headlamp's own API discovery (401 on `/me`, 404 on absent API groups). Filtering by level was not exercised.

**Decisions and findings**
- The level `safe` is shown as "No findings": role analysis does not flag everything (for example `impersonate`), so "safe" would overclaim.
- No translator was found for code outside React in plugin library 0.14.0, so the column header and the values used to sort and filter are English. The badge and tooltip are translated.
- Plugin translation keys must avoid `:` and `.`, which i18next reads as separators.
- `npm run i18n` added `"headlamp": {"i18n": []}` to `package.json`; set to `["en"]`, since an empty list loads no translation file.
- Outlined MUI chips gave about 2.5:1 contrast for red text on the dark theme; filled chips are used instead.
- Many built-in ClusterRoles (`admin`, `edit`, most controllers) come out "Critical (destructive)" because they include `delete`. Faithful to the original, but noisy; a question for the maintainers and for us before any default-on view.

**Status changes:** S6 stays `new`, now implemented for roles.


## 2026-12-22: Differential parity for L1 and L5

`scripts/differential-analysis.mjs` imports the original TypeScript (it only needs type stripping, which Node 24 does) and the port, and compares them on real roles from `kind` and seeded random roles. 0 differences; all seven role issue types were exercised. Dropping `patch` from the RBAC modify verbs produced 1,372 differences, so the comparison does detect changes.

**Status changes:** L1 and L5 `ported` to `parity`.

## 2026-12-22: L2 binding analysis and risk on the Role Bindings table

Tests first (red on missing modules), then the port. The differential script now covers bindings: 0 differences. It registers a resolve hook because the ports use extensionless imports.

**Original behaviour preserved, may look odd:** cluster-admin is matched by `roleRef.name` alone, so a namespaced Role of that name is flagged too; `system:serviceaccounts` groups are not flagged; `system:basic-user` and other built-in bindings to `system:authenticated` rate "Critical (destructive)" although their roles are harmless.

**Deviations (UI layer only, the analysis is unchanged)**
- "Cluster-Wide Scope" is dropped for a RoleBinding to a ClusterRole, which grants only within its namespace.
- A binding whose role is missing or unreadable, with no findings of its own, shows "Unknown", not "No findings".

**Column design:** the role lists are loaded by the cells, which keep an index that sorting reads. Filtering is off for this column because the table caches filter values. Known limits: a sort applied before the roles load is not redone; roles are listed cluster-wide, so a user who may read roles only in some namespaces sees "Unknown" (not tried).

**Verified:** in Headlamp with a ServiceAccount that can list bindings but not roles: affected rows show "Unknown". The first attempt was invalid because the demo's `demo-everyone-is-god` binding gave that account full access. MUI's info colours fail WCAG AA for "Medium" (3.86:1); it is now black on `info.light` (8:1 or better).

**Status changes:** L2 `todo` to `parity`; L15 started (stays `todo`).

## 2026-12-22: L3 and L4

Tests first, then the ports; the differential script covers both with 0 differences, and all 19 issue types of the four analyses are exercised. `analyzePrincipalSecurity` takes an optional role analyser so the principal list can cache results. The only text change is the em dash in the public-access description.

**Original behaviour preserved, may look odd:** the public-access issue repeats a group name once per grant; "Unrestricted Delete Access" is raised for any delete grant, however narrow.

**Status changes:** L3 and L4 `todo` to `parity`.

## 2026-12-22: Principals page (F5, L15)

A new page under Security, at `/rbactory/principals`, built on `listPrincipals`. Tests first.

**Deviations from the Go backend**
- It kept a principal's roles by `kind:name`, so same-named Roles in different namespaces collapsed and only one was analysed. Roles are now kept by identity.
- A service account subject without a namespace takes the binding's namespace. Users and groups ignore any namespace.
- "Cluster-Wide Scope" is shown only when a ClusterRoleBinding grants the ClusterRole.

**Verified in Headlamp:** the page renders in light and dark without page errors, and its role and binding links open Headlamp's details panel. Forbidden lists are covered by unit tests only on this page. Performance was measured on the pure join, not in the browser.

**Status changes:** F5 and L15 `todo` to `spike`.

## 2026-12-22: Explaining ratings (S1, S2)

**Why:** user feedback: the rating tooltips name findings but not their cause, and the role drawer showed nothing about them.

**Done:** a "Security findings" section on Role, ClusterRole and binding details (which is also what the drawer shows), and a "Why?" dialog per row on the Principals page, listing findings per role.

**Failure:** the first Principals version used the table's expandable rows. Headlamp's `Table` computes its grid from the columns only, so the extra expand column shifted every cell. Unit tests stub the table and did not see it; only the browser check did. Do not use `renderDetailPanel` with Headlamp's `Table`.

**Original behaviour now visible, looks like a bug (not changed):** `*` in `verbs` is not counted by the sensitive or destructive checks. A role with every verb on `secrets` rates "High", while `get` alone rates "Critical (sensitive)"; every verb on deployments is not reported as destructive.

**Limits:** findings give resources without their API group or `resourceNames`; the Rules table above has both.

**Status changes:** S1 and S2 `todo` to `ported`.

## 2026-12-22: Wildcard verbs, matching rules, table layout

**Decision (user approved):** `*` in `verbs` counts as every verb. The original rated every verb on `secrets` only "High", below `get` alone. A cluster-admin rule is not repeated as "Destructive Permissions". The differential script leaves out the three changed finding types for roles with a `*` verb and still reports 0 differences.

**Matching rules:** the "Matching rules N" text was a bare count. It is now a button that shows the rules, including resource names. `matchingRules` and the analysis share one set of rule selectors, and a test holds their counts equal.

**Table:** the "Why?" button was cut off at some widths. Columns now have explicit widths; checked at 1280, 1600, 1920 and 2100 px. Namespaced bindings are shown as `namespace/name`.

## 2026-12-22: Wildcard resources and named objects

**Decision (user approved):**
- A `*` resource counts as including the sensitive resources when the rule's `apiGroups` include `""` or `*`. A cluster-admin rule is not repeated.
- Sensitive and destructive findings are `medium` when every rule behind them has `resourceNames` and none covers `secrets` or `*`. The finding says why.
- Principals keep the most severe finding of each type. With equal severities the original kept the first, and now severities can differ, so the first could have hidden a worse one.

**Differential:** random rules now include `resourceNames`. 0 differences outside the intended cases; dropping `patch` from the modify verbs still gives 2,240.

**Still open:** a `*` resource in the RBAC API group does not count as RBAC modification (it rates "High" as wildcard resources).

## 2026-12-22: Rules become the source of truth

Wrote `docs/security-analysis-rules.md` from Kubernetes matching semantics and its RBAC guidance, not from the code. It supersedes parity with the original for the analysis. The implementation is not yet checked or changed against it.

## 2026-12-22: Independent review of the code against the rules

A reviewer with no conversation context checked `src/` against `docs/security-analysis-rules.md`, running the code where it could. **The code does not implement the rules.** Nothing changed yet.

- **Under-reported (shows "No findings" or "Low"):** R02, R05 to R08, R12 to R14, R19 (node proxy, tokens, impersonation, running or entering pods, certificates, PersistentVolumes, webhooks, port-forward); ordinary writes and reads (R18, R21 to R24); combinations C1 to C3; implicit groups for principals (P1); `system:serviceaccounts`, `system:anonymous`, `system:masters` subjects (B01, B03, B04); principals and bindings with missing roles shown as definite (P5, B07).
- **Over-reported:** any binding to `system:authenticated` is critical, including stock discovery bindings (B02); every delete is critical (R17); ConfigMaps and ServiceAccounts rated like Secrets (R20); API groups ignored (M2); cluster-scoped rules counted through a RoleBinding (S2); a finding from the role name alone.
- **Errors in the rules themselves, to fix first:** `patch` or `update` on Secrets returns the object, so it discloses; `bind` through a RoleBinding is effective in that namespace (checked in `escalation_check.go`), so S2 is wrong for it; `patch` on pods can change the image; named-object downgrades are wrong for R01, R03 and R12; C1 omits `patch`; constrained impersonation uses `authentication.k8s.io` (checked); `get` alone no longer opens exec from 1.35 (feature gate checked); duplicate ID R07.

## 2026-12-22: Analysis rebuilt from the rules

**The original analysis was broken and did not follow the Kubernetes implementation** (user's wording). It ignored API groups and `resourceNames`, treated `*` inconsistently, rated by role name, and missed most documented escalation paths. The port had reproduced it faithfully and called that `parity`. Parity no longer applies to the analysis: L1 to L4 are `drop`, L16 is `new`.

**Rules fixed first**, from the review above: `patch`/`update` on Secrets disclose them; `bind` works through a RoleBinding; `patch` on pods is a workload change; named-object downgrades for R01, R03, R12; `patch` in C1; constrained impersonation (R26); B05 withdrawn. **Decisions (user):** the proposals for D1 to D5; D6 is that built-in objects are rated like any other and can be filtered out (section 10).

**Code:** the rule tables are data (`catalogue.ts`), evaluated by `analyze.ts`. Removed the five old analysis modules, their tests and `scripts/differential-analysis.mjs` (nothing left to compare with).

**Visible changes:** ratings cite rule IDs; unreadable roles show "Unknown" or "At least"; "No findings" is neutral; Origin columns and "Hide built-in" (F3 of the rules).

**Failure:** a test fixture without `apiGroups` had passed against the old code. Such a rule grants nothing.

**Not implemented:** section 8 (who can access a resource, F7).

**Not decided:** the principal page rates the `system:masters` group by its bindings; B04 is applied to bindings only, and section 7 does not say which is meant.

## 2026-12-22: `system:masters` rated as a principal (P6)

Settles the open point above (user approved). The group is listed on the Principals page whether or not anything binds it, rated by B04. The dialog puts that finding first, under "From the group itself, not from any role or binding", and the B04 reason now says that changing bindings does not limit its members, on bindings as well as on principals.

## 2026-12-22: Second independent review

A fresh reviewer checked the rebuilt code and the rules, with probes and upstream sources. **Open, nothing changed yet.** Items are as reported; not re-verified.

**Rules:** `impersonate-on:*` is granted on target resources, not on `authentication.k8s.io` (R26); C1 overstates `bind` on `roles` alone, and `update`/`patch` on bindings cannot change `roleRef`; named `bind` of `cluster-admin` is rated down; C3 ignores which signer; C2 ignores whether names overlap; R06 named may be too low; B01 to B03 are unspecified for principals; `apiservices` writes and Namespace subresources under S2 are missing.

**Code:** the cluster-scoped list is incomplete (S5); R15 ignores scope (S2); principal ratings drop B01 to B03; `pods/*` and bare `userextras` match though RBAC would not (M3); `resourceNames` is ignored with a `*` group (M4); combinations name no role or binding (E3); table ratings show no scope (S4) or E5 note; a missing role is never named (E4); an unbound `system:masters` counts as built-in; R24 matches `/debugger`; partial multi-cluster lists may look complete; table ratings are not cached.

## 2026-12-22: Fixes for the second review

Each item was checked against Kubernetes source or documentation first. **User decisions:** `bind` naming `cluster-admin` stays critical; R06 is `high` for named objects; writing `apiservices` is `high` (R27); B findings count for the principal that is that subject (P7); an unbound `system:masters` stays built-in.

**Where the report was not followed as written:** `update`/`patch` on *ClusterRoleBindings* with `bind` is still C1, because subjects can be added to the existing `cluster-admin` binding. RoleBinding edits and `bind` on `roles` alone are not.

**Rules changed:** M3, S2, R04, R06, R09, R24, R26 split with new R28, new R27, C1 to C3, P4, P7, E4.

**Also:** dialogs list the deciding grant first; missing roles are named; table tooltips show scope and the "not every risk" note; role ratings are cached.

**Not verified:** the cluster-scoped entries the test cluster does not serve (`clustertrustbundles`, `storageversionmigrations`, `devicetaintrules`, `storageversions`); that waiting on `isLoading` covers partial multi-cluster answers (no multi-cluster setup here).

**Not yet independently reviewed** since these changes.

## 2026-12-22: Real API servers and several clusters

Three kind clusters: 1.34, 1.36.4, and 1.36.4 with every alpha and beta API enabled. 1.37 could not be tried (kind 0.30 cannot bootstrap it).

**`hack/verify-rules.mjs`** checks what the rules claim about Kubernetes against an API server (matching, scope, `system:masters`, `deletecollection` on Secrets, C1 to C3, constrained impersonation). No claim failed on either 1.36 cluster.

**S5 is now tested against the server's own resource list** (`testdata/apiResources.ts`). It found `resourcepoolstatusrequests` missing.

**Failures found with several clusters selected** (both fixed):
- Headlamp returns partial lists with `isLoading: false` while a cluster is pending, so the earlier `isLoading` fix did nothing and pending roles showed as unreadable. `listState` now looks for each selected cluster's answer.
- One cluster refusing a list marked every cluster's ratings incomplete.

The Principals page now shows the clusters that have answered and names those still loading.

**Failure in testing:** the demo fixtures bind full control to `system:authenticated`, which made a "restricted" account unrestricted. Remove that binding before testing restricted access.

**Limit:** a cluster restricted to allowed namespaces is listed once per namespace; a namespace still pending within an answered cluster is not detected.

## 2026-12-22: Namespaces still loading within a cluster

Closes the limit above. With allowed namespaces, Headlamp makes one request per namespace but reports one result per cluster, so bindings in a slow namespace showed their roles as unreadable (reproduced on `rbactory-b`). Such a cluster now counts as pending until the list has finished once.

**Trade-off:** while another cluster is still loading, a namespace-limited cluster waits with it, because `isFetching` covers the whole list.

## 2026-12-22: Third independent review, and fixes

The reviewer found no severe regression, but: several `verify-rules.mjs` checks could not fail for the reason they named (so "no claim failed" above claimed more than it showed); R06 rated Job edits as running code; C1 was reported for a `bind` that cannot reach `cluster-admin`; literal `impersonate:*` was reported although it grants nothing; `system:masters` was missing for a cluster without readable bindings; the R04 reason was wrong about deleting one Secret.

**User decisions:** Job `update`/`patch` is an ordinary change; C1 needs a `bind` that covers `cluster-admin`.

**Found while fixing, missed by all three reviews:** a `*` verb did not include `bind`, `escalate`, `approve` or `impersonate` on a named resource, so for example `*` on `users` did not report R03. Against rule M1.

**Verifier:** rewritten so that refusals must be Forbidden, scope claims use real requests, it refuses a cluster where a new signed-in user already has access, and it cleans up after a failure. 0 claims failed on both 1.36 clusters.

## 2026-12-22: Comparing the analysis with the authorizer

`hack/compare-rules.mjs` generates random roles, asks a kind API server what each permits, and checks both directions against what is reported. Its list of requests per rule is written from the rules document, not from the code. `npm run check:rules` makes the cluster (`hack/kind-rules.yaml`: Kubernetes 1.36.4, every alpha and beta API), runs this and `verify-rules.mjs`, and deletes it.

**One engine defect:** R02 said "any verb", so a `*` resource with a verb such as `impersonate:arbitrary-node` or `bind` was rated critical for kubelet access. R02 now lists the verbs a proxied request can have.

**Other disagreements were errors in the script** (names on top-level `create`, subresources literally called `*`, too few resources and URLs tried, R28 under a `*` verb).

**What it does not check:** levels; R15; that a reported R17, R21 or R22 is founded (only samples are tried); whether a permitted request has the consequence the rules describe.

`esbuild` is used to load the engine. It is a listed development dependency, so an upgrade of the plugin library cannot remove it; the range matches the version `vite` already brought in, so nothing new is installed. It is not part of the plugin bundle.

## Who can access a resource (F7)

- The page is called "Access Audit" (user's choice), with a line saying it shows who can access, not who has: in Kubernetes "audit" usually means the API server's audit log.
- Rules section 8 was one paragraph; it now has W1 to W7. Two choices a reviewer may want to change: group members are not listed again under their own names (a group's row stands for them), and the level rates the access to the resource asked about, not the whole role, so R01 never appears here.
- Deviation from the original: the original asks the backend about one existing object. This asks about a resource, optionally narrowed by verb, namespace and name, from the RBAC lists in the browser.
- The list loading and its notices moved from the Principals page into `useRbacData`. This found a case where a list failure that could not be tied to a cluster left ratings unmarked; fixed.
- `hack/compare-rules.mjs` now also checks, for every request it asks, that `whoCan` lists the user exactly when the server permits it. Seeds 1 to 3, 600 roles each: no disagreements. Three faults put into `whoCan` on purpose were each caught.
- Removed `AccessGrant` and `ResourceRef` from `types.ts`: carried over from the original and unused.

## Fourth independent review

A reviewer with no context reported these, and all are fixed, with tests:

- Allowed namespaces: Principals and Access Audit read Roles and RoleBindings only there, and showed the result as complete (E6).
- C1 missed editing a ClusterRoleBinding other than `cluster-admin` that grants it, such as kubeadm's. Any named one now counts (D7).
- A RoleBinding also grants `watch` on its own Namespace (S2). R03 treated a *user* named `system:masters` like the group.
- Access Audit: a group chosen with a suggestion stayed for the next resource, and nothing said the resource was in the core group; "Built-in" looked only at the bindings that answered; R15 was reported; verbs that grant nothing were listed; a `*` limited to names looked unlimited; unreadable roles were not named.
- The "Why?" dialogs kept a copy of the row, so an update did not reach them.
- `locales/en/translation_old.json` had been committed.

It also showed that `compare-rules.mjs` passed with four serious faults planted at once: it checked only that the subject appeared in a "who can" answer, never checked R15, compared IDs without the resources and verbs behind them, and had one user with one binding per case. It now uses users, groups and ServiceAccounts with up to two bindings, goes through `listPrincipals`, and checks verbs, coverage, R15 and three namespaces. Each of the four faults is now caught. Default cases per seed went from 600 to 200, because each costs more. Levels are still not compared.

Not fixed: custom cluster-scoped resources are taken as namespaced (S5), so Access Audit can list RoleBinding subjects for them, and does not say so. A dropped watch in Headlamp might leave pages stale; not verified.

## Reports (F16, F17)

- The original had a YAML access report on its resource view; this log had missed it. Its report pasted names into YAML unescaped, and said nothing about what it could not read.
- Two reports, specified in rules section 12: one for the question on the Access Audit page, and one for every permission rated high or higher. Markdown for people, CSV for spreadsheets; both made in the browser with no new dependency.
- The sensitive set is not a second list: it is the section 5 rows rated high or higher.
- Extending the comparison to the report found that asking about `userextras/*` found nothing, because a rule written that way grants nothing. Fixed; this also affected typing it on the Access Audit page.
- A report of the whole cluster repeats `cluster-admin` holders in every part. Kept: it is true, and the summary table puts them first.
- Built-in controllers hold many of these permissions, so a real cluster's sensitive report is long. There is no filter for built-in subjects in the file; CSV can be filtered in a spreadsheet, Markdown cannot.
- Dependencies: none added. `tsconfig.json` now sets `resolveJsonModule`, to put the plugin's version in a report.

## A repository of its own (2026-12-23)

- The plugin is its own repository, not a folder beside the original frontend and backend. Earlier entries that mention `../k8s-rbactory-*` paths or their read-only mounts describe the old layout.
- The devcontainer no longer mounts the originals: it would fail to start where they are not neighbours. Clone them elsewhere when porting.
- The GitHub CLI is now a devcontainer feature.
- Added `LICENSE` (Apache-2.0), which the file headers already named, and a real README.

## GitHub Actions

- `ci.yml`: type check, lint with no warnings, formatting, tests, build, Storybook build and up-to-date translations, on pushes to `main` and pull requests.
- `rules.yml`: `npm run check:rules`, when the rules, `src/rbac/`, `hack/` or the lockfile change, or by hand.
- Actions are pinned to commits and the token is read-only. Before writing them, each command was seen to fail on a planted fault and to pass on a clean checkout.
