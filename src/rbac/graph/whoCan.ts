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

// Section 8 of docs/security-analysis-rules.md: who can access a resource.

import {
  analyzeRules,
  findSubjectFindings,
  highestLevel,
  isSignificant,
  SUPERUSER_GROUP,
  superuserFinding,
} from '../analysis/analyze';
import {
  effectiveInNamespace,
  groupMatches,
  isClusterScoped,
  isNamed,
  namesExclude,
  resourceMatches,
  verbMatches,
} from '../analysis/catalogue';
import { getLevelPriority } from '../analysis/severity';
import type { Finding, PolicyRule, Rating, Subject } from '../types';
import { identify, PrincipalBinding, strongest } from './principals';
import { IndexedRole, resolveRoleRef, RoleIndex } from './roleRef';

export interface AccessQuery {
  group: string;
  /** A subresource is written "pods/exec". */
  resource: string;
  verb?: string;
  /** Several verbs at once: only these are counted, and `*` becomes those it covers. */
  verbs?: string[];
  namespace?: string;
  name?: string;
}

/** What one binding lets its subjects do to the resource. */
export interface AccessGrant {
  binding: PrincipalBinding;
  /** Absent only for system:masters, which needs no role. */
  role?: IndexedRole;
  /** Where it applies; absent means cluster-wide. */
  namespace?: string;
  verbs: string[];
  /** The object names it is limited to; absent when it is not. */
  names?: string[];
  /** The PolicyRules behind it, as written. */
  rules: PolicyRule[];
  findings: Finding[];
}

export interface AccessEntry extends Subject {
  cluster?: string;
  grants: AccessGrant[];
  /** B01 to B06: findings about who the subject is. */
  ownFindings: Finding[];
  verbs: string[];
  /** F1: whether every binding that names it is built-in. */
  builtIn: boolean;
  /** W7: bindings naming it that could not be followed. */
  missing: PrincipalBinding[];
  /** W6: of this access. */
  rating: Rating;
}

export interface AccessResult {
  /** Highest level first. */
  entries: AccessEntry[];
  /** W7: bindings that could apply, but whose role is not available. */
  unresolved: PrincipalBinding[];
}

const VERB_ORDER = ['*', 'get', 'list', 'watch', 'create', 'update', 'patch', 'delete'];
const sortVerbs = (verbs: Iterable<string>) => {
  const rank = (v: string) => (VERB_ORDER.indexOf(v) + 1 || VERB_ORDER.length + 1) - 1;
  return [...new Set(verbs)].sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
};

/** W2: whether the binding's scope can reach what is asked about. */
function reaches(binding: PrincipalBinding, { group, resource, namespace, name }: AccessQuery) {
  if (binding.kind === 'ClusterRoleBinding') return true;
  if (!isClusterScoped(group, resource)) return !namespace || namespace === binding.namespace;
  // S2: the two cluster-scoped things a RoleBinding can reach.
  const ownNamespace = group === '' && resource.split('/')[0] === 'namespaces';
  if (ownNamespace) return !name || name === binding.namespace;
  return group === 'rbac.authorization.k8s.io' && resource === 'clusterroles';
}

/**
 * The resources to look the findings up by. "userextras/*" stands for any extra key, but written in
 * a rule it grants nothing, so the rule's own matching resources stand in for it.
 */
const lookedUp = (rule: PolicyRule, resource: string) =>
  resource.endsWith('/*') ? rule.resources!.filter(r => resourceMatches(r, resource)) : [resource];

/** W1 to W3: the verbs one rule gives on the resource, through this binding. */
function verbsOf(rule: PolicyRule, binding: PrincipalBinding, query: AccessQuery): string[] {
  const { group, resource } = query;
  const wanted = query.verbs ?? (query.verb ? [query.verb] : undefined);
  if (!rule.apiGroups?.some(g => groupMatches(g, group))) return [];
  if (!rule.resources?.some(r => resourceMatches(r, resource))) return [];
  const scoped = binding.kind === 'RoleBinding' && isClusterScoped(group, resource);
  // A RoleBinding reaches a Namespace only under its own name.
  const name = scoped && group === '' ? binding.namespace : query.name;
  if (name && isNamed(rule) && !rule.resourceNames!.includes(name)) return [];

  let verbs = rule.verbs ?? [];
  if (wanted) verbs = wanted.filter(w => verbs.some(v => verbMatches(v, w)));
  if (scoped) {
    const effective = (v: string) => effectiveInNamespace(group, resource, v);
    verbs = verbs
      .flatMap(v => (v === '*' ? ['get', 'watch', 'update', 'patch', 'delete', 'bind'] : [v]))
      .filter(effective);
  }
  // W5: a verb that section 2 says grants nothing has no finding.
  const gives = (v: string) =>
    v === '*' ||
    analyzeRules(
      [{ apiGroups: [group], resources: lookedUp(rule, resource), verbs: [v] }],
      'cluster'
    ).length > 0;
  return verbs.filter(v => !namesExclude(rule, resource, v) && gives(v));
}

function grantOf(
  binding: PrincipalBinding,
  role: IndexedRole,
  query: AccessQuery
): AccessGrant | null {
  const scope = binding.kind === 'ClusterRoleBinding' ? 'cluster' : 'namespace';
  // W6: each matching rule, narrowed to the resource asked about, and the rule it came from.
  const written = new Map<PolicyRule, PolicyRule>();
  const names = new Set<string>();
  let unnamed = false;
  for (const rule of role.rules ?? []) {
    const verbs = verbsOf(rule, binding, query);
    if (!verbs.length) continue;
    if (isNamed(rule)) rule.resourceNames!.forEach(n => names.add(n));
    else unnamed = true;
    const narrowed: PolicyRule = {
      apiGroups: [query.group],
      resources: lookedUp(rule, query.resource),
      verbs,
      ...(isNamed(rule) && { resourceNames: rule.resourceNames }),
    };
    written.set(narrowed, rule);
  }
  if (!written.size) return null;
  // W6: not the combinations, nor what describes how a whole rule is written.
  const findings = analyzeRules([...written.keys()], scope)
    .filter(f => !/^C/.test(f.id) && f.id !== 'R15')
    .map(f => ({ ...f, rules: f.rules.map(r => written.get(r)!) }));
  return {
    binding,
    role,
    ...(scope === 'namespace' && { namespace: binding.namespace }),
    verbs: sortVerbs([...written.keys()].flatMap(r => r.verbs!)),
    ...(!unnamed && { names: [...names] }),
    rules: [...written.values()],
    findings,
  };
}

/** `isListed` says whether every list of a cluster could be read, as for listPrincipals. */
export function whoCan(
  bindings: PrincipalBinding[],
  index: RoleIndex,
  query: AccessQuery,
  {
    isListed = () => true,
    clusters: selected = [],
  }: { isListed?: (cluster?: string) => boolean; clusters?: string[] } = {}
): AccessResult {
  const found = new Map<string, { subject: Subject; cluster?: string; grants: AccessGrant[] }>();
  const missing = new Map<string, PrincipalBinding[]>();
  const custom = new Set<string>();
  const unresolved: PrincipalBinding[] = [];
  const keyOf = (cluster: string | undefined, s: Subject) =>
    JSON.stringify([cluster, s.kind, s.name, s.namespace]);

  for (const binding of bindings) {
    // F1 looks at every binding that names a subject, not only those that answer.
    if (!binding.builtIn) {
      for (const s of binding.subjects ?? []) {
        const who = identify(s, binding);
        if (who) custom.add(keyOf(binding.cluster, who));
      }
    }
    if (!reaches(binding, query)) continue;
    const role = resolveRoleRef(binding, index);
    const subjects = (binding.subjects ?? []).flatMap(s => identify(s, binding) ?? []);
    if (!role) {
      unresolved.push(binding);
      for (const s of subjects) {
        const key = keyOf(binding.cluster, s);
        missing.set(key, [...(missing.get(key) ?? []), binding]);
      }
      continue;
    }
    const grant = grantOf(binding, role, query);
    if (!grant) continue;
    for (const subject of subjects) {
      const key = keyOf(binding.cluster, subject);
      const entry = found.get(key) ?? { subject, cluster: binding.cluster, grants: [] };
      found.set(key, entry);
      if (!entry.grants.some(g => g.binding === binding)) entry.grants.push(grant);
    }
  }

  // W4: the superuser group needs no binding and no role.
  const clusters = new Set([...selected, ...bindings.map(b => b.cluster)]);
  for (const cluster of clusters.size ? clusters : [undefined]) {
    const subject = { kind: 'Group', name: SUPERUSER_GROUP };
    const key = keyOf(cluster, subject);
    const entry = found.get(key) ?? { subject, cluster, grants: [] };
    found.set(key, entry);
  }

  const entries = [...found.entries()].map(([key, { subject, cluster, grants }]): AccessEntry => {
    const masters = subject.kind === 'Group' && subject.name === SUPERUSER_GROUP;
    const granted = grants.flatMap(g => g.findings);
    const ownFindings = masters
      ? [superuserFinding()]
      : findSubjectFindings([subject], isSignificant(granted));
    const findings = strongest([...ownFindings, ...granted]);
    return {
      ...subject,
      cluster,
      grants,
      ownFindings,
      verbs: masters ? query.verbs ?? [query.verb ?? '*'] : sortVerbs(grants.flatMap(g => g.verbs)),
      builtIn: !custom.has(key),
      missing: missing.get(key) ?? [],
      rating: {
        level: highestLevel(findings),
        findings,
        complete: isListed(cluster) && !missing.has(key),
      },
    };
  });

  const rank = (e: AccessEntry) => getLevelPriority(e.rating.level);
  const order = (e: AccessEntry) => [e.kind, e.name, e.namespace ?? '', e.cluster ?? ''].join('\n');
  entries.sort((a, b) => rank(b) - rank(a) || order(a).localeCompare(order(b)));
  return { entries, unresolved };
}
