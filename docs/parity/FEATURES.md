# Feature parity: k8s-rbactory (current) vs. Headlamp plugin

Source of truth for "did we port it?". One row per user-visible capability or reusable logic unit.
Update the row in the **same commit** that changes its status. `WORKLOG.md` is the chronological companion.

Original repositories (read-only reference; paths are relative to them):
- FE = `src/` of [k8s-rbactory-frontend](https://github.com/djryanj/k8s-rbactory-frontend)
- BE = [k8s-rbactory-backend](https://github.com/djryanj/k8s-rbactory-backend)

## Status values

| Status | Meaning |
|---|---|
| `todo` | Not started |
| `spike` | Rendered or implemented for the demo only; no complete tests or i18n yet |
| `ported` | Implemented with tests, i18n, a11y, and story where applicable |
| `parity` | Verified against the original on the same fixture or cluster (see Evidence) |
| `host` | Headlamp provides this itself; nothing to port |
| `drop` | Deliberately not carried over; reason is in the Notes |
| `new` | Headlamp-only addition, absent from the original |

Rules: never mark `parity` without Evidence. Never delete a row; change its status to `drop` with a reason.

## A. Pure logic (framework-independent, port with tests first)

| ID | Capability | Original | Headlamp port | Status | Evidence / Notes |
|---|---|---|---|---|---|
| L1 | Role security analysis (wildcard-all, wildcard verbs, wildcard resources, sensitive resources, destructive verbs, RBAC modification, cluster scope) | FE `components/RBACVisualizer/utils/securityAnalysis.ts` `analyzeRoleSecurity` |  | `drop` | The original is broken here: it does not follow how Kubernetes RBAC matches. Replaced by L16, which follows `docs/security-analysis-rules.md`. |
| L2 | Binding security analysis (cluster-admin binding, cluster binding, wildcard subject, system:authenticated / unauthenticated, plus the role's own issues) | FE `securityAnalysis.ts` `analyzeBindingSecurity` |  | `drop` | The original is broken here: it does not follow how Kubernetes RBAC matches. Replaced by L16, which follows `docs/security-analysis-rules.md`. |
| L3 | Principal security analysis (bound roles' issues, one per type; service account notice) | FE `securityAnalysis.ts` `analyzePrincipalSecurity` |  | `drop` | The original is broken here: it does not follow how Kubernetes RBAC matches. Replaced by L16, which follows `docs/security-analysis-rules.md`. |
| L4 | Resource-access security analysis (public, sensitive exposure, delete, wildcard, excessive write, cluster-wide) | FE `securityAnalysis.ts` `analyzeResourceAccessSecurity` |  | `drop` | The original is broken here: it does not follow how Kubernetes RBAC matches. Replaced by L16, which follows `docs/security-analysis-rules.md`. The who-can-access question is answered under F7 (rules section 8). |
| L5 | Severity model, priority, sort | FE `types/security.types.ts` | `src/rbac/types.ts`, `src/rbac/analysis/severity.ts` | `ported` | The six levels and their order are kept (section 4 of the rules). `severity.test.ts`. The unused predicates and sort were removed. `RISK_LEVEL_DEFINITIONS` is split out as L6 |
| L6 | Risk level definitions and tooltip text | FE `types/security.types.ts` `RISK_LEVEL_DEFINITIONS` | | `todo` | Strings need i18n |
| L7 | Verb classification (risk per verb, category, description) | FE `utils/security/verbClassification.ts` | | `todo` | |
| L8 | Rule analysis helpers | FE `components/RBACVisualizer/utils/ruleAnalysis.ts` | | `todo` | |
| L9 | Role and binding YAML generation | FE `utils/yamlGenerator.ts` | | `todo` | |
| L10 | YAML formatters for display | FE `components/RBACVisualizer/utils/yamlFormatters.ts` | | `todo` | |
| L11 | Input validation (resource name, namespace, subject name, sanitize) | FE `utils/validation.ts` | | `todo` | |
| L12 | Preset roles (view, edit, admin, cluster-admin, developer, cicd, monitoring) | FE `utils/presetRoles.ts` | | `todo` | Compare against Headlamp's built-in `view`/`edit`/`admin` ClusterRoles before keeping all seven |
| L13 | Resource metadata and categories | FE `utils/resourceMetadata.ts`, `utils/clusterResourceTransformer.ts` | | `todo` | |
| L14 | Common CRD catalogue | FE `utils/commonCRDs.ts` | | `todo` | Candidate to replace with live CRD discovery from the cluster |
| L15 | Principal and relationship graph join (roles, bindings, subjects) | BE `internal/k8s/rbac_analyzer.go`, `rbac.go` | `src/rbac/graph/` | `spike` | Moves client-side; the Go service is dropped (D1). `listPrincipals` and `resolveRoleRef`, with `principals.test.ts`, `roleRef.test.ts`; implied groups, scope per grant and combinations (rules section 7); 5,000 bindings and 2,000 roles in under 2 s in the test. Resource-access join: `whoCan.ts` (F7) |
| L16 | Security analysis from written rules: matching, scope, role, combination, binding and principal rules | replaces L1 to L4 | `src/rbac/analysis/analyze.ts`, `catalogue.ts`, `src/rbac/graph/principals.ts` | `new` | Spec: `docs/security-analysis-rules.md`. Tests named by rule ID in `analyze.test.ts` and `principals.test.ts`; `system:masters` is always listed (P6). Findings of the second independent review fixed (see `WORKLOG.md`); those fixes are not yet reviewed |

## B. Read and explore features

| ID | Capability | Original | Headlamp port | Status | Evidence / Notes |
|---|---|---|---|---|---|
| F1 | List ClusterRoles / Roles | FE `RBACBrowser`; BE `GET /clusterroles`, `GET /resources` | | `host` + `todo` | Headlamp has list views already; our value is the join, filters and risk column |
| F2 | List ClusterRoleBindings / RoleBindings | FE `RBACBrowser`; BE `GET /clusterrolebindings` | | `host` + `todo` | As F1 |
| F3 | Role detail with rules table | FE `RelationshipViews/RoleRelationshipView.tsx`; BE `GET /clusterroles/{name}` | | `todo` | Candidate: `registerDetailsViewSection` on Role / ClusterRole |
| F4 | Binding relationship view (binding to role to subjects) | FE `RelationshipViews/BindingRelationshipView.tsx`; BE `GET /relationships/{kind}/{name}` | | `todo` | Candidate: details section on bindings |
| F5 | Principal list (users, groups, service accounts) with effective permissions | FE `RBACBrowser/components/PrincipalCard.tsx`; BE `GET /principals` | `src/components/Principals/` | `spike` | Lists each subject with bindings, roles, origin and rating, including what it gets through implied groups; built-in subjects can be hidden; `PrincipalsPage.test.tsx`; checked in Headlamp on `kind`. Missing: a permissions (resource and verb) view. Sidebar label is English only; the story has not been viewed |
| F6 | Principal relationship view (everything a subject is bound to) | FE `RelationshipViews/PrincipalRelationshipView.tsx` | | `todo` | |
| F7 | Resource access view ("who can access this resource"), shown as "Access Audit" | FE `RelationshipViews/ResourceAccessView.tsx`; BE `GET /resources/{type}/{ns}/{name}/access` | `src/components/AccessAudit/`, `src/rbac/graph/whoCan.ts` | `spike` | Follows rules section 8, from RBAC lists only (no SubjectAccessReview). `whoCan.test.ts` by rule ID, `AccessPage.test.tsx`; `npm run check:rules` compares it with an API server; checked in Headlamp on `kind`. Missing: non-resource URLs, a link from resource pages, a translated sidebar label. The story has not been viewed |
| F8 | Resource list for the access view (types and instances) | FE `RBACBrowser/components/KubernetesResourceCard.tsx`; BE `GET /resources`, `/resources/types` | | `todo` | Headlamp already knows resource kinds |
| F9 | Browser filters (search, namespace, kind, risk) | FE `RBACBrowser/components/BrowserFilters.tsx`, `hooks/useResourceFilters.ts` | | `todo` | |
| F10 | Selection and bulk actions in the browser | FE `RBACBrowser/hooks/useResourceSelection.ts` | | `todo` | |
| F11 | Copy / export YAML of an existing object | FE `shared/CopyButtonGroup.tsx`, `utils/clipboard.ts` | | `host` | Headlamp's details view already shows and copies YAML; verify |
| F12 | Namespace list | BE `GET /namespaces` | | `host` | |
| F13 | Resource counts overview | BE `GET /counts` | | `todo` | |
| F14 | Pagination (limit / offset) | BE query params `limit`, `offset` | | `drop` | Headlamp lists and watches with its own tables; revisit if large-cluster tests need it |
| F15 | Collapsible lists, empty / loading states | FE `shared/CollapsibleList.tsx`, `RBACBrowser/components/EmptyState.tsx`, `LoadingState.tsx` | | `host` | Use Headlamp's `Loader`, `EmptyContent`, `SectionBox` |
| F16 | Downloadable access report for a resource | FE `utils/yamlFormatters.ts` `formatAccessReportYAML`, `shared/ResourceAccessFooter.tsx` | `src/rbac/report/`, `src/components/AccessAudit/ReportButtons.tsx` | `spike` | Missed when this log was first written. Rules section 12. Markdown and CSV in place of YAML, with ratings, evidence and what could not be read. `report.test.ts`, `AccessAuditPage.test.tsx`; files downloaded from Headlamp on `kind`. Not carried over: copy to clipboard |
| F17 | Sensitive-access report: every high or critical permission and who holds it | **Not in original** | `src/rbac/report/report.ts` `sensitiveReport` | `new` | Rules section 12 (X6); the set is derived from the section 5 table. `report.test.ts` by rule ID; `npm run check:rules` compares it with an API server |

## C. Security analysis UI

| ID | Capability | Original | Headlamp port | Status | Evidence / Notes |
|---|---|---|---|---|---|
| S1 | Security analysis panel (issue list grouped by severity) | FE `shared/SecurityAnalysisPanel.tsx` | `src/components/SecurityFindings/` | `ported` | A details view section on roles and bindings, and a dialog per principal; grouped by where findings come from, with scope, highest first. `SecuritySection.test.tsx`; checked in Headlamp on `kind`, light and dark |
| S2 | Security issue card (title, description, resource-verb map) | FE `shared/SecurityIssueCard.tsx` | `src/components/SecurityFindings/FindingList.tsx` | `ported` | Rule ID, level, title, reason, resources and verbs, subjects, and the matching rules on request (`MatchingRules.tsx`); story `FindingList.stories.tsx`. Text follows the rules document, not the original |
| S3 | Risk level tooltip | FE `utils/security/RiskLevelTooltipContent.tsx` | | `todo` | |
| S4 | Verb risk badges | FE `utils/security/verbClassification.ts` `getVerbBadgeClasses` | | `todo` | Re-style with MUI theme tokens |
| S5 | Security analysis inside the policy builder | FE `components/PolicyBuilder/components/PolicyBuilderSecurityAnalysis.tsx` | | `todo` | |
| S6 | Risk column on role / binding tables | not in original | `src/components/RiskBadge/` | `new` | Risk and Origin columns on `headlamp-roles` and `headlamp-rolebindings`. Ratings that could not be completed show as "At least" or "Unknown". `riskColumn.test.tsx`; story `RiskBadge.stories.tsx`; checked in Headlamp on `kind`. Header, sort and filter values are English only; the binding Risk column cannot be filtered |

## D. Authoring (policy builder)

| ID | Capability | Original | Headlamp port | Status | Evidence / Notes |
|---|---|---|---|---|---|
| A1 | Basic information (name, namespace, labels) | FE `RoleConfiguration/BasicInformation.tsx` | | `todo` | |
| A2 | Scope selector (Role vs ClusterRole, namespace) | FE `RoleConfiguration/ScopeSelector.tsx` | | `todo` | |
| A3 | Subject manager (users, groups, service accounts) | FE `RoleConfiguration/SubjectManager.tsx` | | `todo` | |
| A4 | Preset roles picker | FE `RolePresets/RolePresetsCompact.tsx` | | `todo` | Uses L12 |
| A5 | Resource selector (categories, cards, filters, summary) | FE `ResourceSelector/*` | | `todo` | |
| A6 | Permission matrix (resource x verb) | FE `ResourceSelector/PermissionMatrix/*` | | `todo` | |
| A7 | Custom resource / CRD form | FE `ResourceSelector/CustomResourceForm.tsx` | | `todo` | |
| A8 | Live YAML preview | FE `YamlPreview/YamlPreview.tsx` | | `todo` | Candidate: Headlamp's Monaco editor component |
| A9 | Download YAML | FE `utils/yamlGenerator.ts` `downloadYAML`, `utils/filenameUtils.ts` | | `todo` | |
| A10 | Real-time validation and warnings | FE `utils/validation.ts` + `PolicyBuilderTab.tsx` | | `todo` | |
| A11 | Apply generated RBAC to the cluster | **Not in original** (read-only by design) | | `new` | Needs maintainer discussion (issue question 6); off by default |

## E. Infrastructure and shell

| ID | Capability | Original | Headlamp port | Status | Evidence / Notes |
|---|---|---|---|---|---|
| D1 | Go backend API (all handlers) | BE `internal/handlers`, `internal/k8s`, `cmd/api` | n/a | `drop` | Plugins have no backend; the join moves into the plugin (L15). Reason for the original backend was `kubectl proxy` CORS and least privilege, which Headlamp's proxy handles |
| D2 | Middleware (request ID, logging, rate limit, CORS, compression, timeout, recovery) | BE `internal/middleware` | n/a | `drop` | No server |
| D3 | Health endpoints (`/healthz`, `/livez`) | BE `internal/handlers/healthz.go` | n/a | `drop` | No server |
| D4 | Swagger / OpenAPI | BE `api/swagger.json` | n/a | `drop` | No server |
| D5 | Cluster connection UI, retry, error parsing | FE `components/ClusterConnection`, `utils/retry.ts`, `errorParser.ts` | | `host` | Headlamp owns clusters and auth |
| D6 | Config modal, runtime config, feature flags | FE `components/Config`, `utils/runtimeConfig.ts`, `featureFlags.ts` | | `host` | Plugin settings only if needed (`registerPluginSettings`) |
| D7 | Theme toggle | FE `components/ThemeToggle`, `context/theme` | | `host` | Use the MUI theme from Headlamp |
| D8 | Netlify demo mode / no-cluster mode | FE `package.json` scripts `*:netlify`, `*:no-cluster` | | `drop` | Headlamp demo instead; revisit if an offline demo is wanted |
| D9 | Accessibility utilities | FE `utils/accessibility.ts` | | `todo` | Re-check against `jsx-a11y` lint and MUI semantics |
| D10 | Resource icon mappings | FE `icons/config/resourceIconMappings.ts` | | `todo` | Candidate: `registerKindIcon` |
| D11 | Colour system | FE `utils/colors.ts`, Tailwind | | `drop` | Replace with MUI theme palette |
| D12 | i18n | none in original | | `new` | Required upstream: use `useTranslation` |
| D13 | Storybook stories | none in original | | `new` | Required upstream for new components |

## Progress summary

Counts come from the tables above, never typed by hand. From the repo root:

```bash
node scripts/parity-summary.mjs
```
