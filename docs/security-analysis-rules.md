# RBAC security analysis rules

**Status:** draft for SIG review. This document is the source of truth for the security analysis. Code and tests follow it; a change in behaviour starts with a change here. Judgement calls and how they were decided are in [section 11](#11-decisions).

## 1. What the analysis is, and is not

It reads Roles, ClusterRoles, RoleBindings and ClusterRoleBindings and reports what they allow that deserves a reviewer's attention, and why.

It is **not** an authorization decision. It does not see other authorizers (Node, webhook), admission control (including Pod Security admission), aggregated API servers' own checks, or network policy. A finding says that RBAC permits something, not that the cluster would let it happen. No finding does not mean safe.

`npm run check:rules` checks claims made here, and what the implementation reports, against a real API server.

## 2. How a rule matches

All rules below are evaluated the way the Kubernetes RBAC authorizer evaluates them ([source][eval]). A rule in this document **matches** a PolicyRule when the PolicyRule would authorize at least one request that the document rule describes.

| ID | Matching rule |
|---|---|
| M1 | A verb matches if the PolicyRule lists it or lists `*`. |
| M2 | An API group matches if the PolicyRule lists it or lists `*`. `""` is the core group only. A resource with the same name in another group is a different resource. |
| M3 | A resource matches if the PolicyRule lists it, lists `*`, or, for a subresource, lists `*/<subresource>`. `pods` does not match `pods/exec`. `*` matches every resource and subresource. There is no `<resource>/*`: a PolicyRule written that way grants nothing. |
| M4 | An empty or absent `resourceNames` matches every object. A non-empty one matches only those objects. On a top-level resource it does not by itself grant `create` or `deletecollection` ([docs][rbac-names]), so those verbs raise no finding. (Server-side apply can create a named object, but needs `patch` as well, which is reported.) |
| M5 | A non-resource URL matches exactly, or by a trailing `*` as a prefix. |
| M6 | Permissions are additive. There are no deny rules, so nothing elsewhere reduces what a rule grants. |
| M7 | For an aggregated ClusterRole, the `rules` field as stored in the cluster is analysed. |

In the tables below, `userextras/*` means any subresource of `userextras`, `<mode>` is one of `user-info`, `serviceaccount`, `arbitrary-node` and `associated-node`, and `<verb>` is a definite verb. They describe what the document matches; RBAC itself has no such wildcards, so a verb such as `impersonate:*` grants nothing, as does an impersonation mode on a resource it does not check.

## 3. Scope: where a permission applies

| ID | Scope rule |
|---|---|
| S1 | A ClusterRoleBinding grants the role's rules in every namespace and on cluster-scoped resources. |
| S2 | A RoleBinding grants them only in its own namespace, also when it refers to a ClusterRole. Permissions on cluster-scoped resources and non-resource URLs then have no effect and raise no finding, with two exceptions: the binding's own Namespace object (`get`, `watch` through the older `/watch/` path, `update`, `patch`, `delete`, and its `status` and `finalize` subresources), and `bind` on `clusterroles`, which the API server checks in the RoleBinding's namespace ([source][escalation]). |
| S3 | A Role or ClusterRole that is looked at on its own is rated by what it would grant where it can be bound. |
| S4 | Scope is shown with every rating ("in namespace X", "cluster-wide"). It is not a finding and does not change the level. |
| S5 | The built-in cluster-scoped resources are known. A resource that is not in that list, including every custom resource, is assumed namespaced, so it is never dropped. |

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

"Core" is the API group `""`. Every row also obeys sections 2 and 3. **Named** says what happens when the matching PolicyRule has `resourceNames`: a level means the finding is reported at that level as limited to named objects; `same` means the level does not change. Rows that share an ID are one finding.

### 5.1 Control of the cluster or a node

| ID | Finding | API group, resources | Verbs | Level | Named | Why, and source |
|---|---|---|---|---|---|---|
| R01 | Full control | `*` group, `*` resources | `*` | `critical-destructive` | not R01 | Every current and future permission ([docs][rbac-wild]). Limited by `resourceNames`, it is rated by the other rows |
| R02 | Kubelet API access | core `nodes/proxy` | `get`, `list`, `watch`, `create`, `update`, `patch`, `delete`: what a request through the proxy can be; `get` is enough | `critical-destructive` | same | Command execution in every pod on the node, bypassing audit and admission ([guidance][g-nodeproxy]) |
| R03 | Impersonate users or groups | core `users`, `groups` | `impersonate` | `critical-destructive` | `high`; `same` if the names on `groups` include `system:masters` (a user of that name has no special rights) | Act as anyone, including `system:masters` ([guidance][g-imp]) |

### 5.2 Credentials and secret data

| ID | Finding | API group, resources | Verbs | Level | Named | Why, and source |
|---|---|---|---|---|---|---|
| R04 | Read Secrets | core `secrets` | `get`, `list`, `watch`, `update`, `patch`, `deletecollection` | `critical-sensitive` | same | `list` and `watch` reveal contents as `get` does ([guidance][g-secrets]). `update`, `patch` and deleting a collection answer with the Secrets themselves; deleting one Secret does not |
| R05 | Issue ServiceAccount tokens | core `serviceaccounts/token` | `create` | `critical-sensitive` | same | A credential for an existing ServiceAccount ([guidance][g-token]) |

### 5.3 Escalation paths

| ID | Finding | API group, resources | Verbs | Level | Named | Why, and source |
|---|---|---|---|---|---|---|
| R06 | Run workloads | core `pods`, `replicationcontrollers`; `apps` `deployments`, `statefulsets`, `daemonsets`, `replicasets`; `batch` `cronjobs` | `create`, `update`, `patch` | `high` | same | A new pod can mount the namespace's Secrets and run as any of its ServiceAccounts ([guidance][g-workload]). Changing a named workload's template can do the same; changing a running pod's image runs code as that pod |
| R06 | Run workloads | `batch` `jobs` | `create` | `high` | same | As above. A Job's pod template cannot be changed afterwards, so `update` and `patch` are ordinary changes (R21) |
| R07 | Enter running pods | core `pods/exec`, `pods/attach` | `get`, `create` | `high` | medium | Run commands with the pod's identity and data. Before Kubernetes 1.35, `get` is enough |
| R07 | Enter running pods | core `pods/ephemeralcontainers` | `update`, `patch` | `high` | medium | Add a container to a running pod |
| R08 | Impersonate other identities | core `serviceaccounts`; `authentication.k8s.io` `uids`, `userextras/*` | `impersonate` | `high` | same | Gain another identity's rights ([guidance][g-imp]) |
| R09 | Bind roles | `rbac.authorization.k8s.io` `roles`, `clusterroles` | `bind` | `high` | medium; `same` if the names include the ClusterRole `cluster-admin` | Bypasses the check that stops granting rights you lack ([guidance][g-bind]) |
| R10 | Escalate roles | `rbac.authorization.k8s.io` `roles`, `clusterroles` | `escalate` | `high` | medium | Bypasses the same check when editing roles ([guidance][g-escalate]) |
| R11 | Change RBAC | `rbac.authorization.k8s.io` `roles`, `clusterroles`, `rolebindings`, `clusterrolebindings` | `create`, `update`, `patch` | `high` | medium | Hand the holder's own rights to others. Without `bind` or `escalate` the API server blocks granting more than the holder has ([docs][rbac-prevent]) |
| R12 | Approve certificate requests | `certificates.k8s.io` `certificatesigningrequests/approval` | `update`, `patch` | `high` | same | One half of issuing client certificates ([guidance][g-csr]) |
| R13 | Create PersistentVolumes | core `persistentvolumes` | `create` | `high` | medium | `hostPath` volumes reach the node's filesystem ([guidance][g-pv]) |
| R14 | Control admission | `admissionregistration.k8s.io` `validatingwebhookconfigurations`, `mutatingwebhookconfigurations`, `validatingadmissionpolicies`, `validatingadmissionpolicybindings`, `mutatingadmissionpolicies`, `mutatingadmissionpolicybindings` | `create`, `update`, `patch`, `delete`, `deletecollection` | `high` | medium | Weaken security controls, or read and change admitted objects ([guidance][g-webhook]) |
| R27 | Redirect an API group | `apiregistration.k8s.io` `apiservices` | `create`, `update`, `patch` | `high` | same | Sends requests for an API group, and what is in them, to a chosen service ([docs][aggregation]) |
| R15 | Wildcard grant | any group, `*` resources; or any resource, `*` verbs | | `high` | medium | Also grants whatever is added later ([docs][rbac-wild]) |
| R25 | Sign certificate requests | `certificates.k8s.io` `signers` | `approve` | `high` | same | The other half; names may select a whole domain |
| R26 | Constrained impersonation: identity | `authentication.k8s.io` `users`, `groups`, `uids`, `userextras/*` with `impersonate:user-info`; `serviceaccounts` with `impersonate:serviceaccount`; `nodes` with `impersonate:arbitrary-node` or `impersonate:associated-node` | as listed | `high` | same | Act as another identity, for the actions that R28 allows ([docs][impersonation]) |
| R28 | Constrained impersonation: actions | any resource | `impersonate-on:<mode>:<verb>`, written out; a `*` verb is left to R15 | `medium` | same | Which actions may be done while impersonating. Takes effect only with R26 ([docs][impersonation]) |

### 5.4 Change, removal and reading

| ID | Finding | API group, resources | Verbs | Level | Named | Why |
|---|---|---|---|---|---|---|
| R16 | Irreversible deletion | core `namespaces`, `persistentvolumes`, `persistentvolumeclaims`, `secrets`; `apiextensions.k8s.io` `customresourcedefinitions` | `delete`, `deletecollection` | `critical-destructive` | medium, except `secrets`: same | Takes data or dependent objects with it |
| R17 | Delete objects | any other resource | `delete`, `deletecollection` | `medium` | same | Recoverable from manifests |
| R18 | Change Namespaces | core `namespaces` | `update`, `patch` | `medium` | same | Labels drive Pod Security admission and network policy ([guidance][g-ns]) |
| R19 | Reach workloads over the network | core `pods/portforward`, `pods/proxy`, `services/proxy` | `get`, `create` | `medium` | same | Reaches ports that network policy may otherwise protect |
| R20 | Read ConfigMaps | core `configmaps` | `get`, `list`, `watch` | `medium` | same | Configuration that sometimes holds credentials by mistake |
| R21 | Change objects | anything not listed above | any verb other than `get`, `list`, `watch`, `delete`, `deletecollection` | `medium` | same | Changes cluster state |
| R22 | Read | anything not listed above | `get`, `list`, `watch` | `low` | same | |
| R23 | Reviews that store nothing | `authorization.k8s.io` `selfsubjectaccessreviews`, `selfsubjectrulesreviews`, `subjectaccessreviews`, `localsubjectaccessreviews`; `authentication.k8s.io` `selfsubjectreviews`, `tokenreviews` | `create` | `low` | same | Asks a question; changes nothing |
| R24 | Non-resource URLs | `nonResourceURLs` | `get`: `low`, or `medium` if the pattern reaches `/logs`, `/debug` or anything under them; other verbs: `medium` | | same | |

A more specific row replaces R17, R21 and R22 for the permission it describes. A PolicyRule with wildcards matches every row it could authorize, and all of them are reported, together with R17, R21 or R22 for what no row lists. The exception: for a rule that matches R01, R01 alone is reported.

### 5.5 Combinations

Evaluated over all the rules that apply to the same scope, whether they come from one role or several.

| ID | Finding | Needs all of | Level | Why |
|---|---|---|---|---|
| C1 | Grant any role to anyone | `bind` on `clusterroles` (all names, or names including `cluster-admin`) with `create` on `rolebindings` or `clusterrolebindings`, or with `update` or `patch` on `clusterrolebindings` (any names, D7) | `critical-destructive` | Can bind `cluster-admin`, or add subjects to the binding that already grants it. `roleRef` cannot be changed, so editing RoleBindings is not enough ([docs][rbac]). A `bind` limited to other roles is reported by R09 alone |
| C2 | Write any permission into a role | `escalate` with `update` or `patch`, both on `roles` or both on `clusterroles`, able to name the same object | `critical-destructive` | Changes a role that is already bound, with no limit |
| C3 | Mint client certificates | `create` on `certificatesigningrequests`, R12, and R25 for the signer `kubernetes.io/kube-apiserver-client` (no names, that name, or `kubernetes.io/*`) | `critical-destructive` | A certificate for almost any user or group; admission refuses `system:masters` ([guidance][g-csr]) |

C2 limited by `resourceNames` on its `escalate` part is reported at `high`. Where R01 applies, combinations are not repeated.

## 6. Binding rules

A binding reports the role's findings as they apply in the binding's scope, and the following about its subjects. "Significant" means the role's level is `medium` or higher.

| ID | Finding | Condition | Level |
|---|---|---|---|
| B01 | Anyone, without signing in | Group `system:unauthenticated` or User `system:anonymous` | Role significant: at least `high`. Otherwise `low` |
| B02 | Every signed-in user | Group `system:authenticated` | Role significant: at least `high`. Otherwise `low` |
| B03 | Every ServiceAccount, or every one in a namespace | Group `system:serviceaccounts` or `system:serviceaccounts:<namespace>` | Role significant: at least `high`. Otherwise `low` |
| B04 | Superuser group | Group `system:masters` | `critical-destructive`: the API server lets members do anything without consulting RBAC, so no binding, and no removal of one, changes this ([guidance][g-masters]). Also applies to the group as a principal (P6) |
| B06 | Literal `*` in a subject name | | `low`, "probably a mistake": names are compared literally, so it is not a wildcard ([source][subjects]) |
| B07 | Role not available | The role does not exist or cannot be read | B01 to B03 are `low`. The rating is **unknown** without findings, else "at least" the highest one |

B05 is withdrawn: it could not change a rating. There is no finding for the name of a role. A role called `cluster-admin` is judged by its rules.

## 7. Principals

| ID | Rule |
|---|---|
| P1 | A principal's permissions are the union of every binding that applies to it, including through groups it always has: `system:authenticated` for users and ServiceAccounts, and `system:serviceaccounts` and `system:serviceaccounts:<namespace>` for ServiceAccounts. Anonymous requests have `system:unauthenticated`. |
| P2 | Other group memberships of users are not visible in RBAC and are not guessed. |
| P3 | A ServiceAccount is identified by namespace and name. A User subject named `system:serviceaccount:<namespace>:<name>` is that same ServiceAccount. A RoleBinding subject without a namespace means the binding's namespace; in a ClusterRoleBinding it matches nothing ([source][subjects]). Users and groups have no namespace. |
| P4 | Scope is kept per grant. Permissions from different namespaces are not merged, and combinations (5.5) need their parts in an overlapping scope. A combination that one role already reports is not repeated; otherwise it names the roles and bindings it comes from. |
| P5 | The rating is the highest finding. If any applying role is unavailable, the rating is shown as "at least" that level, or **unknown** if there are no findings. |
| P6 | `system:masters` is always listed as a principal, with B04, even when no binding names it. The reason shown must say that the rating comes from the group itself and not from a role or binding. It is built-in when nothing but built-in bindings, or none, name it. |
| P7 | A principal that is itself the subject of B01, B02, B03 or B06 carries that finding, at `high` if what it gets is significant and `low` otherwise (B06 stays `low`). Other members of a group do not repeat it; their grants name the group. |

## 8. Who can access a resource

The question is a resource: its API group and name (a subresource is written `pods/exec`), and optionally a verb, a namespace and an object name. Non-resource URLs cannot be asked about.

| ID | Rule |
|---|---|
| W1 | A rule counts when it matches the API group and resource asked about (M2, M3), and the verb if one is given (M1). |
| W2 | A ClusterRoleBinding always applies. A RoleBinding applies to a namespaced resource, in its own namespace only; on a cluster-scoped resource it applies only as far as S2 says. A namespace given in the question restricts a namespaced resource to what applies there, and is ignored for a cluster-scoped one. A RoleBinding reaches the Namespace object of its own namespace, so its rules are checked against that name. |
| W3 | With an object name, a rule with `resourceNames` counts only if it lists that name, and never for `create` or `deletecollection` on a top-level resource (M4). Without one, such rules count, and the answer says which names they are limited to; a `*` verb so limited is shown as not including those two. |
| W4 | Listed are the subjects that the applying bindings name (identified as in P3), and `system:masters`, which has every verb. A group's row stands for its members: a subject's row shows only what bindings that name it give. |
| W5 | Each answer shows the verbs that give something (one that section 2 says grants nothing is left out), and for each grant the binding, the role, the scope and the PolicyRules. |
| W6 | Findings are those of sections 5 and 6 for the part of each PolicyRule that concerns the resource asked about, so the level rates **this access**, not the role. R01 and R15 describe how a whole rule is written, so neither is reported here. B01 to B03 are significant by this access too. Combinations (5.5) are not evaluated. |
| W7 | If a list could not be read, or an applying binding refers to a role that is not available, say that the answer may be incomplete, and name those bindings and roles. |

There are no thresholds on the number of subjects.

## 9. What every result must show

| ID | Requirement |
|---|---|
| E1 | Each finding shows its rule ID, level, title and a plain-language reason. |
| E2 | Each finding shows the PolicyRules that triggered it: API groups, resources, resource names and verbs. |
| E3 | It shows where they come from: role, binding and scope. |
| E4 | When something could not be read, it says so, naming the role. Missing data never lowers a rating silently. |
| E5 | No findings is shown as "No findings", not "safe", in a neutral colour, with a note that not every risk is checked. |
| E6 | When a cluster is limited to allowed namespaces, Roles and RoleBindings are read only there: pages that join them say which namespaces, and mark that cluster's ratings incomplete. |

## 10. Built-in objects

| ID | Rule |
|---|---|
| F1 | An object is built-in if it has the label `kubernetes.io/bootstrapping: rbac-defaults`, which the API server puts on the roles and bindings it creates. A principal is built-in if every binding that names it is. |
| F2 | Built-in objects are analysed and rated exactly like any other. |
| F3 | Users can filter built-in objects out, or show only them. They are shown by default. |

## 11. Decisions

| # | Question | Decision |
|---|---|---|
| D1 | Is every `delete` critical? | No: only where loss is irreversible (R16, R17) |
| D2 | How sensitive are ConfigMaps? | `medium` to read (R20) |
| D3 | Is reading ServiceAccount objects sensitive? | No, `low`: they hold no credential. R05 covers tokens |
| D4 | Is running workloads `high` or `critical-sensitive`? | `high` (R06): it needs a further step to get the secret |
| D5 | Do the level names mix two things? | Keep the six names |
| D6 | Should built-in roles and bindings be treated differently? | Rated like any other, and filterable (section 10) |
| D7 | Which ClusterRoleBindings can be edited for C1? | Any: several can grant `cluster-admin` (kubeadm makes a second), and a rule does not show which do, so this over-reports rather than misses. RoleBindings are not counted, as none is sure to grant it |

## 12. Reports

A report is a file of answers from section 8 that can be kept or attached to a review. It is made in the browser; nothing is sent anywhere.

| ID | Rule |
|---|---|
| X1 | An **access report** answers one question of section 8. A **sensitive-access report** answers the questions of X6 together. |
| X2 | A report states the question, the clusters, when it was made and by which version. |
| X3 | Everything that could not be read is written in the file: lists refused or still loading, clusters limited to some namespaces (E6), and bindings whose role is not available (W7). A report with any such gap says at the top that it may be incomplete. |
| X4 | Each answer shows the subject, resource, verbs, level, rule IDs, and for each grant the binding, role, scope, object names and the PolicyRules behind it. |
| X5 | A report says what it does not cover: it reads RBAC only, does not know who is in a group, and shows who **can** act, not who has. |
| X6 | The sensitive set is every permission listed by a row of section 5 that is rated `high` or higher: R02 to R14, R16, and R25 to R27. It has one part per rule, and a subject is in a part only if it has that rule's finding there. R01 and R15 describe how a rule is written, and such rules appear through the permissions they give; combinations appear through their parts. A namespace can be given (W2). |
| X7 | Text from the cluster is written so that it cannot become formatting, and in CSV cannot run as a formula. |

## Sources

- [eval]: how the authorizer matches rules
- [subjects]: how it matches subjects and resolves role references
- Kubernetes documentation: [RBAC][rbac] and [RBAC good practices][good]

[escalation]: https://github.com/kubernetes/kubernetes/blob/master/pkg/registry/rbac/escalation_check.go
[aggregation]: https://kubernetes.io/docs/concepts/extend-kubernetes/api-extension/apiserver-aggregation/
[impersonation]: https://kubernetes.io/docs/reference/access-authn-authz/user-impersonation/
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
