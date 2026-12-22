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

// The principal list that the original Go backend computed (rows L15 and F5).

import { analyzePrincipalSecurity } from '../analysis/principalAnalysis';
import { analyzeRoleSecurity } from '../analysis/roleAnalysis';
import { riskOfIssues } from '../analysis/roleRisk';
import type { BindingLike, Risk, RoleLike, SecurityIssue, Subject } from '../types';
import { IndexedRole, resolveRoleRef, RoleIndex } from './roleRef';

export interface PrincipalBinding extends BindingLike {
  kind: string;
  name: string;
  namespace?: string;
  cluster?: string;
}

export interface Principal extends Subject {
  cluster?: string;
  bindings: PrincipalBinding[];
  /** The bound roles that could be found. */
  roles: IndexedRole[];
  /** Those of `roles` that a ClusterRoleBinding grants. */
  clusterWideRoles: IndexedRole[];
  /** Some bound role does not exist or cannot be read, so the rating may be too low. */
  missingRoles: boolean;
  risk: Risk;
}

interface Collected {
  subject: Subject;
  cluster?: string;
  bindings: Set<PrincipalBinding>;
  roles: Set<IndexedRole>;
  clusterWideRoles: Set<IndexedRole>;
  missingRoles: boolean;
}

/** Every subject named by a binding, with what it is bound to. Sorted by kind, name, namespace. */
export function listPrincipals(bindings: PrincipalBinding[], index: RoleIndex): Principal[] {
  const collected = new Map<string, Collected>();

  for (const binding of bindings) {
    const role = resolveRoleRef(binding, index);
    for (const { kind, name, namespace: ns } of binding.subjects ?? []) {
      // Only service accounts are namespaced; in a RoleBinding the namespace may be omitted.
      const namespace = kind === 'ServiceAccount' ? ns || binding.namespace : undefined;
      const key = JSON.stringify([binding.cluster, kind, name, namespace]);
      let entry = collected.get(key);
      if (!entry) {
        entry = {
          subject: { kind, name, ...(namespace ? { namespace } : {}) },
          cluster: binding.cluster,
          bindings: new Set(),
          roles: new Set(),
          clusterWideRoles: new Set(),
          missingRoles: false,
        };
        collected.set(key, entry);
      }
      entry.bindings.add(binding);
      if (!role) entry.missingRoles = true;
      else {
        entry.roles.add(role);
        if (binding.kind === 'ClusterRoleBinding') entry.clusterWideRoles.add(role);
      }
    }
  }

  const cache = new Map<RoleLike, SecurityIssue[]>();
  const analyze = (role: RoleLike) => {
    let issues = cache.get(role);
    if (!issues) cache.set(role, (issues = analyzeRoleSecurity(role)));
    return issues;
  };

  const principals = [...collected.values()].map(entry => {
    const issues = analyzePrincipalSecurity(entry.subject, [...entry.roles], role => {
      const found = analyze(role);
      // A ClusterRole granted only by RoleBindings is not cluster-wide.
      return entry.clusterWideRoles.has(role as IndexedRole)
        ? found
        : found.filter(i => i.details.type !== 'cluster-scope');
    });
    return {
      ...entry.subject,
      cluster: entry.cluster,
      bindings: [...entry.bindings],
      roles: [...entry.roles],
      clusterWideRoles: [...entry.clusterWideRoles],
      missingRoles: entry.missingRoles,
      risk: riskOfIssues(issues),
    };
  });

  const order = (p: Principal) => [p.kind, p.name, p.namespace ?? '', p.cluster ?? ''].join('\n');
  return principals.sort((a, b) => order(a).localeCompare(order(b)));
}
