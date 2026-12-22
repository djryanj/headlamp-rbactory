# RBAC security analysis rules

**Status:** draft for review. This document is the source of truth for the security analysis. Code and tests follow it; a change in behaviour starts with a change here. Judgement calls still open are listed in [section 10](#10-open-decisions).

## 1. What the analysis is, and is not

It reads Roles, ClusterRoles, RoleBindings and ClusterRoleBindings and reports what they allow that deserves a reviewer's attention, and why.

It is **not** an authorization decision. It does not see other authorizers (Node, webhook), admission control (including Pod Security admission), aggregated API servers' own checks, or network policy. A finding says that RBAC permits something, not that the cluster would let it happen. No finding does not mean safe.

## 2. How a rule matches

All rules below are evaluated the way the Kubernetes RBAC authorizer evaluates them ([source][eval]). A rule in this document **matches** a PolicyRule when the PolicyRule would authorize at least one request that the document rule describes.

| ID | Matching rule |
|---|---|
| M1 | A verb matches if the PolicyRule lists it or lists `*`. |
| M2 | An API group matches if the PolicyRule lists it or lists `*`. `""` is the core group only. A resource with the same name in another group is a different resource. |
| M3 | A resource matches if the PolicyRule lists it, lists `*`, or, for a subresource, lists `*/<subresource>`. `pods` does not match `pods/exec`. `*` matches every resource and subresource. |
| M4 | An empty or absent `resourceNames` matches every object. A non-empty one matches only those objects, and therefore never grants a top-level `create` or `deletecollection` ([docs][rbac-names]). |
| M5 | A non-resource URL matches exactly, or by a trailing `*` as a prefix. |
| M6 | Permissions are additive. There are no deny rules, so nothing elsewhere reduces what a rule grants. |
| M7 | For an aggregated ClusterRole, the `rules` field as stored in the cluster is analysed. |

## 3. Scope: where a permission applies

| ID | Scope rule |
|---|---|
| S1 | A ClusterRoleBinding grants the role's rules in every namespace and on cluster-scoped resources. |
| S2 | A RoleBinding grants them only in its own namespace, also when it refers to a ClusterRole. Rules on cluster-scoped resources and non-resource URLs then have no effect and raise no finding. The exception is the binding's own Namespace object. |
| S3 | A Role or ClusterRole that is looked at on its own is rated by what it would grant where it can be bound. |
| S4 | Scope is shown with every rating ("in namespace X", "cluster-wide"). It is not a finding and does not change the level. |

## 4. Severity levels

A level describes the **worst consequence** of the permission in its scope. In order, highest first:

| Level | Meaning | Test |
|---|---|---|
| `critical-destructive` | Full control of the scope or of a node, or irreversible loss of data | Could the holder take over, or destroy something that cannot be recreated from its manifest? |
| `critical-sensitive` | Obtains credentials or secret data | Does the holder learn a secret or get a credential? |
| `high` | Gains permissions not directly granted, runs code, or changes security controls | Is this a documented escalation path? |
| `medium` | Changes or removes ordinary objects, or a higher risk limited to named objects | Can the holder change the cluster's state? |
| `low` | Reads non-sensitive data | Read only? |
| `safe` | Grants nothing. Shown to users as "No findings" | Are there no findings? |

The rating of a role, binding or principal is the highest level among its findings.

## 5. Role rules

"Core" is the API group `""`. Every row also obeys sections 2 and 3. **Named** says what happens when the matching PolicyRule has `resourceNames`: `medium` means the finding is reported at `medium` as limited to named objects; `same` means the level does not change.

### 5.1 Control of the cluster or a node

| ID | Finding | API group, resources | Verbs | Level | Named | Why, and source |
|---|---|---|---|---|---|---|
| R01 | Full control | `*` group, `*` resources | `*` | `critical-destructive` | medium | Every current and future permission ([docs][rbac-wild]) |
| R02 | Kubelet API access | core `nodes/proxy` | any, including `get` | `critical-destructive` | same | Command execution in every pod on the node, bypassing audit and admission ([guidance][g-nodeproxy]) |
| R03 | Impersonate users or groups | core `users`, `groups` | `impersonate`, `impersonate:*` | `critical-destructive` | `high` | Act as anyone, including `system:masters` ([guidance][g-imp]) |

### 5.2 Credentials and secret data

| ID | Finding | API group, resources | Verbs | Level | Named | Why, and source |
|---|---|---|---|---|---|---|
| R04 | Read Secrets | core `secrets` | `get`, `list`, `watch` | `critical-sensitive` | same | `list` and `watch` reveal contents as `get` does ([guidance][g-secrets]) |
| R05 | Issue ServiceAccount tokens | core `serviceaccounts/token` | `create` | `critical-sensitive` | same | A credential for an existing ServiceAccount ([guidance][g-token]) |

### 5.3 Escalation paths

| ID | Finding | API group, resources | Verbs | Level | Named | Why, and source |
|---|---|---|---|---|---|---|
| R06 | Run workloads | core `pods`, `replicationcontrollers`; `apps` `deployments`, `statefulsets`, `daemonsets`, `replicasets`; `batch` `jobs`, `cronjobs` | `create`; for all but `pods` also `update`, `patch` | `high` | medium | A new pod can mount the namespace's Secrets and run as any of its ServiceAccounts ([guidance][g-workload]) |
| R07 | Enter running pods | core `pods/exec`, `pods/attach` | `get`, `create` | `high` | medium | Run commands with the pod's identity and data |
| R07 | Enter running pods | core `pods/ephemeralcontainers` | `update`, `patch` | `high` | medium | Add a container to a running pod |
| R08 | Impersonate other identities | core `serviceaccounts`; `authentication.k8s.io` `uids`, `userextras/*` | `impersonate`, `impersonate:*` | `high` | same | Gain another identity's rights ([guidance][g-imp]) |
| R09 | Bind roles | `rbac.authorization.k8s.io` `roles`, `clusterroles` | `bind` | `high` | medium | Bypasses the check that stops granting rights you lack ([guidance][g-bind]) |
| R10 | Escalate roles | `rbac.authorization.k8s.io` `roles`, `clusterroles` | `escalate` | `high` | medium | Bypasses the same check when editing roles ([guidance][g-escalate]) |
| R11 | Change RBAC | `rbac.authorization.k8s.io` `roles`, `clusterroles`, `rolebindings`, `clusterrolebindings` | `create`, `update`, `patch` | `high` | medium | Hand the holder's own rights to others. Without `bind` or `escalate` the API server blocks granting more than the holder has ([docs][rbac-prevent]) |
| R12 | Approve certificates | `certificates.k8s.io` `certificatesigningrequests/approval`; `signers` | `update`, `patch`; `approve` | `high` | medium | Part of issuing client certificates ([guidance][g-csr]) |
| R13 | Create PersistentVolumes | core `persistentvolumes` | `create` | `high` | medium | `hostPath` volumes reach the node's filesystem ([guidance][g-pv]) |
| R14 | Control admission webhooks | `admissionregistration.k8s.io` `validatingwebhookconfigurations`, `mutatingwebhookconfigurations` | `create`, `update`, `patch`, `delete` | `high` | medium | Read, and for mutating webhooks change, every admitted object ([guidance][g-webhook]) |
| R15 | Wildcard grant | any group, `*` resources; or any resource, `*` verbs | | `high` | medium | Also grants whatever is added later ([docs][rbac-wild]) |

### 5.4 Change, removal and reading

| ID | Finding | API group, resources | Verbs | Level | Named | Why |
|---|---|---|---|---|---|---|
| R16 | Irreversible deletion | core `namespaces`, `persistentvolumes`, `persistentvolumeclaims`, `secrets`, `nodes`; `apiextensions.k8s.io` `customresourcedefinitions` | `delete`, `deletecollection` | `critical-destructive` | medium, except `secrets`: same | Takes data or dependent objects with it |
| R17 | Delete objects | any other resource | `delete`, `deletecollection` | `medium` | same | Recoverable from manifests |
| R18 | Change Namespaces | core `namespaces` | `update`, `patch` | `medium` | same | Labels drive Pod Security admission and network policy ([guidance][g-ns]) |
| R19 | Reach workloads over the network | core `pods/portforward`, `pods/proxy`, `services/proxy` | `get`, `create` | `medium` | same | Reaches ports that network policy may otherwise protect |
| R20 | Read ConfigMaps | core `configmaps` | `get`, `list`, `watch` | `medium` | same | Configuration that sometimes holds credentials by mistake |
| R21 | Change objects | anything not listed above | any verb other than `get`, `list`, `watch`, `delete`, `deletecollection` | `medium` | same | Changes cluster state |
| R22 | Read | anything not listed above | `get`, `list`, `watch` | `low` | same | |
| R23 | Self-review | `authorization.k8s.io` `selfsubjectaccessreviews`, `selfsubjectrulesreviews`; `authentication.k8s.io` `selfsubjectreviews` | `create` | `low` | same | Asks about one's own rights; stores nothing. Overrides R21 |
| R24 | Non-resource URLs | `nonResourceURLs` | `get`: `low`; others: `medium` | | same | |

A more specific row replaces R21 and R22 for the permission it describes. A PolicyRule with wildcards matches every row it could authorize, and all of them are reported, except that R01 alone is reported for a rule that matches it.

### 5.5 Combinations

Evaluated over all the rules that apply to the same scope, whether they come from one role or several.

| ID | Finding | Needs all of | Level | Why |
|---|---|---|---|---|
| C1 | Grant any role to anyone | R09 (`bind`) and `create` or `update` on `rolebindings` or `clusterrolebindings` | `critical-destructive` | Can bind `cluster-admin` in that scope |
| C2 | Write any permission into a role | R10 (`escalate`) and `create`, `update` or `patch` on `roles` or `clusterroles` | `critical-destructive` | No limit on what the role grants |
| C3 | Mint client certificates | `create` on `certificatesigningrequests` and R12 | `critical-destructive` | A certificate for any user name or group ([guidance][g-csr]) |

A combination limited by `resourceNames` on its `bind` or `escalate` part is reported at `high`.

## 6. Binding rules

A binding reports the role's findings as they apply in the binding's scope, and the following about its subjects. "Significant" means the role's level is `medium` or higher.

| ID | Finding | Condition | Level |
|---|---|---|---|
| B01 | Anyone, without signing in | Group `system:unauthenticated` or User `system:anonymous` | Role significant: at least `high`. Otherwise `low` |
| B02 | Every signed-in user | Group `system:authenticated` | Role significant: at least `high`. Otherwise `low` |
| B03 | Every ServiceAccount, or every one in a namespace | Group `system:serviceaccounts` or `system:serviceaccounts:<namespace>` | Role significant: at least `high`. Otherwise `low` |
| B04 | Superuser group | Group `system:masters` | `critical-destructive`: members bypass RBAC entirely ([guidance][g-masters]) |
| B05 | Default ServiceAccount | ServiceAccount `default` with a significant role | `low`: every pod that names no ServiceAccount gets it |
| B06 | Literal `*` in a subject name | | `low`, "probably a mistake": names are compared literally, so it is not a wildcard ([source][subjects]) |
| B07 | Role not available | The role does not exist or cannot be read | Rating is **unknown**, or "at least" the level the subject findings reach |

There is no finding for the name of a role. A role called `cluster-admin` is judged by its rules.

## 7. Principals

| ID | Rule |
|---|---|
| P1 | A principal's permissions are the union of every binding that applies to it, including through groups it always has: `system:authenticated` for users and ServiceAccounts, and `system:serviceaccounts` and `system:serviceaccounts:<namespace>` for ServiceAccounts. Anonymous requests have `system:unauthenticated`. |
| P2 | Other group memberships of users are not visible in RBAC and are not guessed. |
| P3 | A ServiceAccount is identified by namespace and name. A RoleBinding subject without a namespace means the binding's namespace ([source][subjects]). Users and groups have no namespace. |
| P4 | Scope is kept per grant. Permissions from different namespaces are not merged, and combinations (5.5) need their parts in an overlapping scope. |
| P5 | The rating is the highest finding. If any applying role is unavailable, the rating is shown as "at least" that level, or **unknown** if there are no findings. |

## 8. Who can access a resource

For a given resource, list every subject for which some applicable binding matches under sections 2 and 3, with the verbs, scope and the binding and role that grant them. Findings use the levels in sections 5 and 6. There are no thresholds on the number of subjects. If any binding or role cannot be read, say that the list may be incomplete.

## 9. What every result must show

| ID | Requirement |
|---|---|
| E1 | Each finding shows its rule ID, level, title and a plain-language reason. |
| E2 | Each finding shows the PolicyRules that triggered it: API groups, resources, resource names and verbs. |
| E3 | It shows where they come from: role, binding and scope. |
| E4 | When something could not be read, it says so. Missing data never lowers a rating silently. |
| E5 | No findings is shown as "No findings", not "safe", with a link to section 1's limits. |

## 10. Open decisions

Each has a proposed answer above. Change the table first, then the code.

| # | Question | Proposed | Alternative |
|---|---|---|---|
| D1 | Is every `delete` critical? | No: only where loss is irreversible (R16, R17) | Any delete is `critical-destructive` |
| D2 | How sensitive are ConfigMaps? | `medium` to read (R20) | `critical-sensitive`, like Secrets |
| D3 | Is reading ServiceAccount objects sensitive? | No, `low`: they hold no credential. R05 covers tokens | `critical-sensitive` |
| D4 | Is running workloads `high` or `critical-sensitive`? | `high` (R06): it needs a further step to get the secret | Critical, since it reaches every Secret in the namespace |
| D5 | Do the level names mix two things (destructive, sensitive)? | Keep the six names | One scale: critical, high, medium, low |
| D6 | Should built-in `system:` roles and bindings be marked? | Rate them like any other | Label them as built-in so reviewers can filter |

## Sources

- [eval]: how the authorizer matches rules
- [subjects]: how it matches subjects and resolves role references
- Kubernetes documentation: [RBAC][rbac] and [RBAC good practices][good]

[eval]: https://github.com/kubernetes/kubernetes/blob/master/pkg/apis/rbac/v1/evaluation_helpers.go
[subjects]: https://github.com/kubernetes/kubernetes/blob/master/pkg/registry/rbac/validation/rule.go
[rbac]: https://kubernetes.io/docs/reference/access-authn-authz/rbac/
[rbac-names]: https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources
[rbac-wild]: https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources
[rbac-prevent]: https://kubernetes.io/docs/reference/access-authn-authz/rbac/#privilege-escalation-prevention-and-bootstrapping
[good]: https://kubernetes.io/docs/concepts/security/rbac-good-practices/
[g-secrets]: https://kubernetes.io/docs/concepts/security/rbac-good-practices/#listing-secrets
[g-workload]: https://kubernetes.io/docs/concepts/security/rbac-good-practices/#workload-creation
[g-pv]: https://kubernetes.io/docs/concepts/security/rbac-good-practices/#persistent-volume-creation
[g-nodeproxy]: https://kubernetes.io/docs/concepts/security/rbac-good-practices/#access-to-proxy-subresource-of-nodes
[g-escalate]: https://kubernetes.io/docs/concepts/security/rbac-good-practices/#escalate-verb
[g-bind]: https://kubernetes.io/docs/concepts/security/rbac-good-practices/#bind-verb
[g-imp]: https://kubernetes.io/docs/concepts/security/rbac-good-practices/#impersonate-verb
[g-csr]: https://kubernetes.io/docs/concepts/security/rbac-good-practices/#csrs-and-certificate-issuing
[g-token]: https://kubernetes.io/docs/concepts/security/rbac-good-practices/#token-request
[g-webhook]: https://kubernetes.io/docs/concepts/security/rbac-good-practices/#control-admission-webhooks
[g-ns]: https://kubernetes.io/docs/concepts/security/rbac-good-practices/#namespace-modification
[g-masters]: https://kubernetes.io/docs/concepts/security/rbac-good-practices/#least-privilege
