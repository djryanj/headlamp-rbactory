/*
 * Copyright 2026 The Kubernetes Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Port of FE components/RBACVisualizer/utils/securityAnalysis.ts `analyzeRoleSecurity` (parity row L1).
// Behaviour, including its quirks, is pinned by roleAnalysis.test.ts. One deliberate deviation:
// a "*" verb counts as every verb in the sensitive, destructive and RBAC modification checks.
// Titles and descriptions are English identifiers here; the UI translates them via the issue
// `details.type` (see docs/parity/WORKLOG.md).

import type { IssueDetails, PolicyRule, ResourceVerbMap, RoleLike, SecurityIssue } from '../types';

const SENSITIVE_RESOURCES = ['secrets', 'configmaps', 'serviceaccounts'];
/** Verbs that make access to a sensitive resource worth flagging. */
const SENSITIVE_ACCESS_VERBS = ['*', 'get', 'list', 'watch', 'create', 'update', 'patch', 'delete'];
const DESTRUCTIVE_VERBS = ['*', 'delete', 'deletecollection'];
const RBAC_RESOURCES = ['roles', 'clusterroles', 'rolebindings', 'clusterrolebindings'];
const RBAC_MODIFY_VERBS = ['*', 'create', 'update', 'patch', 'delete', 'bind', 'escalate'];

const unique = <T>(items: readonly T[]): T[] => [...new Set(items)];

const has = (list: string[] | undefined, value: string) => !!list?.includes(value);
const hasAny = (list: string[] | undefined, values: readonly string[]) =>
  !!list?.some(v => values.includes(v));

/**
 * Builds resource -> verbs from `rules`. Every resource accepted by `includeResource` gets the
 * verbs `verbsOf(rule)` from each rule naming it, merged across rules and de-duplicated.
 */
function buildResourceVerbMap(
  rules: PolicyRule[],
  includeResource: (resource: string) => boolean,
  verbsOf: (rule: PolicyRule) => string[]
): ResourceVerbMap {
  const map: ResourceVerbMap = {};
  for (const rule of rules) {
    for (const resource of rule.resources ?? []) {
      if (includeResource(resource)) {
        (map[resource] ??= []).push(...verbsOf(rule));
      }
    }
  }
  for (const resource of Object.keys(map)) {
    map[resource] = unique(map[resource]);
  }
  return map;
}

// Quirk kept from the original: an apiGroups of [""] counts too.
const isWildcardAll = (r: PolicyRule) =>
  has(r.resources, '*') && has(r.verbs, '*') && (has(r.apiGroups, '*') || has(r.apiGroups, ''));

/** Which rules each finding about rules is about. */
const RULE_SELECTORS: Partial<Record<IssueDetails['type'], (rule: PolicyRule) => boolean>> = {
  'wildcard-all': isWildcardAll,
  'wildcard-verbs': r => has(r.verbs, '*'),
  'wildcard-resources': r => has(r.resources, '*'),
  'sensitive-resources': r => hasAny(r.resources, SENSITIVE_RESOURCES),
  // A cluster-admin rule is already reported as such.
  'destructive-verbs': r => hasAny(r.verbs, DESTRUCTIVE_VERBS) && !isWildcardAll(r),
  'rbac-modification': r => hasAny(r.resources, RBAC_RESOURCES),
  // Rules that name resources, at least one of them outside the RBAC kinds.
  'cluster-scope': r =>
    !!r.resources?.length && !r.resources.every(v => RBAC_RESOURCES.includes(v)),
};

/** The rules of `role` behind a finding of this type. */
export function matchingRules(type: IssueDetails['type'], role: RoleLike): PolicyRule[] {
  const selects = RULE_SELECTORS[type];
  return selects ? (role.rules ?? []).filter(selects) : [];
}

export function analyzeRoleSecurity(role: RoleLike): SecurityIssue[] {
  const issues: SecurityIssue[] = [];
  const rules = role.rules;
  if (!rules) return issues;

  // Cluster-admin equivalent.
  const wildcardAllRules = matchingRules('wildcard-all', role);
  const hasWildcardAll = wildcardAllRules.length > 0;
  if (hasWildcardAll) {
    issues.push({
      severity: 'critical-destructive',
      title: 'Cluster Admin Equivalent',
      description:
        'This role grants full access to all resources (*/*/*), equivalent to cluster-admin.',
      details: {
        type: 'wildcard-all',
        apiGroups: unique(wildcardAllRules.flatMap(r => r.apiGroups ?? [])),
        resourceVerbMap: { '*': ['*'] },
        affectedRules: wildcardAllRules.length,
      },
    });
  }

  // Wildcard verbs and resources are reported separately, unless wildcard-all already covers them.
  const wildcardVerbRules = matchingRules('wildcard-verbs', role);
  if (wildcardVerbRules.length > 0 && !hasWildcardAll) {
    const resourceVerbMap: ResourceVerbMap = {};
    for (const resource of unique(wildcardVerbRules.flatMap(r => r.resources ?? []))) {
      resourceVerbMap[resource] = ['*'];
    }
    issues.push({
      severity: 'high',
      title: 'Wildcard Verbs',
      description:
        'This role uses wildcard (*) for verbs, granting all actions on specified resources.',
      details: { type: 'wildcard-verbs', resourceVerbMap, affectedRules: wildcardVerbRules.length },
    });
  }

  const wildcardResourceRules = matchingRules('wildcard-resources', role);
  if (wildcardResourceRules.length > 0 && !hasWildcardAll) {
    issues.push({
      severity: 'high',
      title: 'Wildcard Resources',
      description:
        'This role uses wildcard (*) for resources, granting access to all resource types.',
      details: {
        type: 'wildcard-resources',
        resourceVerbMap: { '*': unique(wildcardResourceRules.flatMap(r => r.verbs ?? [])) },
        affectedRules: wildcardResourceRules.length,
      },
    });
  }

  // Sensitive resources: flagged only when some rule on them has a dangerous verb.
  const sensitiveRules = matchingRules('sensitive-resources', role);
  if (sensitiveRules.some(r => hasAny(r.verbs, SENSITIVE_ACCESS_VERBS))) {
    issues.push({
      severity: 'critical-sensitive',
      title: 'Sensitive Resource Access',
      description:
        'This role grants access to sensitive resources like secrets, configmaps, or serviceaccounts.',
      details: {
        type: 'sensitive-resources',
        resourceVerbMap: buildResourceVerbMap(
          sensitiveRules,
          resource => SENSITIVE_RESOURCES.includes(resource),
          r => r.verbs ?? []
        ),
        affectedRules: sensitiveRules.length,
      },
    });
  }

  const destructiveRules = matchingRules('destructive-verbs', role);
  if (destructiveRules.length > 0) {
    issues.push({
      severity: 'critical-destructive',
      title: 'Destructive Permissions',
      description:
        'This role includes delete or deletecollection verbs, which can permanently remove resources.',
      details: {
        type: 'destructive-verbs',
        resourceVerbMap: buildResourceVerbMap(
          destructiveRules,
          () => true,
          r => (r.verbs ?? []).filter(v => DESTRUCTIVE_VERBS.includes(v))
        ),
        affectedRules: destructiveRules.length,
      },
    });
  }

  // Privilege escalation: can change RBAC objects. Read-only access and "impersonate" do not count.
  const rbacRules = matchingRules('rbac-modification', role);
  if (rbacRules.some(r => hasAny(r.verbs, RBAC_MODIFY_VERBS))) {
    issues.push({
      severity: 'high',
      title: 'Privilege Escalation Risk',
      description:
        'This role can modify RBAC resources, potentially allowing privilege escalation.',
      details: {
        type: 'rbac-modification',
        resourceVerbMap: buildResourceVerbMap(
          rbacRules,
          resource => RBAC_RESOURCES.includes(resource),
          r => r.verbs ?? []
        ),
        affectedRules: rbacRules.length,
      },
    });
  }

  if (role.kind === 'ClusterRole') {
    const nonRbacRules = matchingRules('cluster-scope', role);
    if (nonRbacRules.length > 0) {
      issues.push({
        severity: 'low',
        title: 'Cluster-Wide Scope',
        description:
          'This is a ClusterRole with access across all namespaces. Ensure this is intentional.',
        details: {
          type: 'cluster-scope',
          affectedRules: nonRbacRules.length,
          namespaceCount: 'all',
        },
      });
    }
  }

  return issues;
}
