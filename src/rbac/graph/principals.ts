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

// Section 7 of docs/security-analysis-rules.md: who the bindings name, and what each one gets.

import {
  analyzeRules,
  findCombinations,
  findSubjectFindings,
  highestLevel,
  isSignificant,
  Scope,
  sortFindings,
  SUPERUSER_GROUP,
} from '../analysis/analyze';
import type { BindingLike, Finding, PolicyRule, Rating, Subject } from '../types';
import { IndexedRole, resolveRoleRef, RoleIndex } from './roleRef';

export interface PrincipalBinding extends BindingLike {
  kind: string;
  name: string;
  namespace?: string;
  cluster?: string;
  /** F1. */
  builtIn?: boolean;
}

/** One binding applying to a principal. */
export interface Grant {
  binding: PrincipalBinding;
  /** Absent when the role does not exist or cannot be read. */
  role?: IndexedRole;
  /** The group the principal gets it through; absent when the binding names the principal. */
  via?: string;
  /** Where it applies; absent means cluster-wide. */
  namespace?: string;
  findings: Finding[];
}

/** Section 5.5 findings that need more than one of the grants. */
export interface Combination {
  namespace?: string;
  findings: Finding[];
  /** The grants whose rules make up the combination. */
  sources: Grant[];
}

export interface Principal extends Subject {
  cluster?: string;
  /** The bindings that name it. */
  bindings: PrincipalBinding[];
  grants: Grant[];
  /** P6, P7: findings about who the principal is, not about one of its roles. */
  ownFindings: Finding[];
  combinations: Combination[];
  builtIn: boolean;
  rating: Rating;
}

const SA_USER = /^system:serviceaccount:([^:]+):([^:]+)$/;

/** P3: who a binding's subject is, or null when it matches nobody. */
export function identify(subject: Subject, binding: PrincipalBinding): Subject | null {
  const { kind, name } = subject;
  if (kind === 'ServiceAccount') {
    const namespace = subject.namespace || binding.namespace;
    return namespace ? { kind, name, namespace } : null;
  }
  const sa = kind === 'User' && SA_USER.exec(name);
  return sa ? { kind: 'ServiceAccount', namespace: sa[1], name: sa[2] } : { kind, name };
}

/** P1: the groups a principal always belongs to. */
function implicitGroups({ kind, name, namespace }: Subject): string[] {
  if (kind === 'ServiceAccount') {
    return [
      'system:serviceaccounts',
      `system:serviceaccounts:${namespace}`,
      'system:authenticated',
    ];
  }
  if (kind !== 'User') return [];
  return [name === 'system:anonymous' ? 'system:unauthenticated' : 'system:authenticated'];
}

const scopeOf = (b: PrincipalBinding): Scope =>
  b.kind === 'ClusterRoleBinding' ? 'cluster' : 'namespace';

/** One finding per ID, keeping the highest. */
export function strongest(findings: Finding[]): Finding[] {
  const byId = new Map<string, Finding>();
  for (const f of sortFindings(findings)) if (!byId.has(f.id)) byId.set(f.id, f);
  return [...byId.values()];
}

/** P4: combinations across the grants that share a scope, unless one grant already has it. */
function combine(grants: Grant[]): Combination[] {
  const found: Combination[] = [];
  const key = (f: Finding) => `${f.id} ${f.level}`;
  const known = new Set<string>();
  const add = (applying: Grant[], scope: Scope, namespace?: string) => {
    const rules: PolicyRule[] = [...new Set(applying.flatMap(g => g.role?.rules ?? []))];
    const reported = new Set(applying.flatMap(g => g.findings.map(key)));
    const findings = findCombinations(rules, scope).filter(
      f => !reported.has(key(f)) && !known.has(key(f))
    );
    if (!findings.length) return;
    const used = new Set(findings.flatMap(f => f.rules));
    const sources = applying.filter(g => g.role?.rules?.some(r => used.has(r)));
    found.push({ ...(namespace && { namespace }), findings, sources });
  };

  const clusterWide = grants.filter(g => !g.namespace);
  add(clusterWide, 'cluster');
  found.forEach(c => c.findings.forEach(f => known.add(key(f))));
  for (const namespace of new Set(grants.flatMap(g => g.namespace ?? []))) {
    add([...clusterWide, ...grants.filter(g => g.namespace === namespace)], 'namespace', namespace);
  }
  return found;
}

/**
 * Every subject named by a binding, with what it gets. `isListed` says whether every list of a
 * cluster could be read, and `clusters` names clusters that may have no readable binding (P6).
 * Sorted by kind, name, namespace.
 */
export function listPrincipals(
  bindings: PrincipalBinding[],
  index: RoleIndex,
  {
    isListed = () => true,
    clusters: selected = [],
  }: { isListed?: (cluster?: string) => boolean; clusters?: string[] } = {}
): Principal[] {
  const named = new Map<
    string,
    { subject: Subject; cluster?: string; bindings: Set<PrincipalBinding> }
  >();
  const byGroup = new Map<string, PrincipalBinding[]>();
  const groupKey = (cluster: string | undefined, name: string) => JSON.stringify([cluster, name]);

  for (const binding of bindings) {
    for (const subject of binding.subjects ?? []) {
      const who = identify(subject, binding);
      if (!who) continue;
      const key = JSON.stringify([binding.cluster, who.kind, who.name, who.namespace]);
      let entry = named.get(key);
      if (!entry) {
        entry = { subject: who, cluster: binding.cluster, bindings: new Set() };
        named.set(key, entry);
      }
      entry.bindings.add(binding);
      if (who.kind === 'Group') {
        const k = groupKey(binding.cluster, who.name);
        const list = byGroup.get(k);
        if (list) list.push(binding);
        else byGroup.set(k, [binding]);
      }
    }
  }

  // P6: list the superuser group in every cluster, bound or not.
  const clusters = new Set([...selected, ...bindings.map(b => b.cluster)]);
  for (const cluster of clusters.size ? clusters : [undefined]) {
    const subject = { kind: 'Group', name: SUPERUSER_GROUP };
    const key = JSON.stringify([cluster, subject.kind, subject.name, undefined]);
    if (!named.has(key)) named.set(key, { subject, cluster, bindings: new Set() });
  }

  // Every principal in a group shares these, so work each out once.
  const resolved = new Map<PrincipalBinding, Omit<Grant, 'via'>>();
  const grantOf = (binding: PrincipalBinding) => {
    let grant = resolved.get(binding);
    if (!grant) {
      const role = resolveRoleRef(binding, index);
      const scope = scopeOf(binding);
      grant = {
        binding,
        role,
        namespace: scope === 'cluster' ? undefined : binding.namespace,
        findings: role ? roleFindings(role, scope) : [],
      };
      resolved.set(binding, grant);
    }
    return grant;
  };
  const cache = new Map<IndexedRole, Partial<Record<Scope, Finding[]>>>();
  const roleFindings = (role: IndexedRole, scope: Scope) => {
    const entry = cache.get(role) ?? {};
    cache.set(role, entry);
    return (entry[scope] ??= analyzeRules(role.rules ?? [], scope));
  };

  const principals = [...named.values()].map(({ subject, cluster, bindings: own }): Principal => {
    const grants: Grant[] = [...own].map(b => ({ ...grantOf(b) }));
    for (const via of implicitGroups(subject)) {
      for (const b of byGroup.get(groupKey(cluster, via)) ?? []) {
        if (!own.has(b)) grants.push({ ...grantOf(b), via });
      }
    }
    const combinations = combine(grants);
    const granted = [...grants.flatMap(g => g.findings), ...combinations.flatMap(c => c.findings)];
    const ownFindings = findSubjectFindings([subject], isSignificant(granted));
    const findings = strongest([...ownFindings, ...granted]);
    return {
      ...subject,
      cluster,
      bindings: [...own],
      grants,
      ownFindings,
      combinations,
      builtIn: [...own].every(b => b.builtIn),
      rating: {
        level: highestLevel(findings),
        findings,
        complete: isListed(cluster) && grants.every(g => g.role),
      },
    };
  });

  const order = (p: Principal) => [p.kind, p.name, p.namespace ?? '', p.cluster ?? ''].join('\n');
  return principals.sort((a, b) => order(a).localeCompare(order(b)));
}
