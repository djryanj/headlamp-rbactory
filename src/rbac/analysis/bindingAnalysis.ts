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

// Port of FE securityAnalysis.ts `analyzeBindingSecurity` (parity row L2).
// Behaviour, including its quirks, is pinned by bindingAnalysis.test.ts.

import type { BindingLike, RoleLike, SecurityIssue } from '../types';
import { analyzeRoleSecurity } from './roleAnalysis';

/** Issues of the binding itself, followed by those of `role` when it is given. */
export function analyzeBindingSecurity(binding: BindingLike, role?: RoleLike): SecurityIssue[] {
  const issues: SecurityIssue[] = [];
  const subjects = binding.subjects ?? [];
  const names = subjects.map(s => `${s.kind}:${s.name}`);
  const roleName = binding.roleRef?.name;
  const withRoleName = roleName ? { roleName } : {};

  // Quirk kept from the original: matched by name, even for a namespaced Role.
  if (roleName === 'cluster-admin') {
    issues.push({
      severity: 'critical-destructive',
      title: 'Cluster Admin Binding',
      description: 'This binding grants cluster-admin privileges, full control over the cluster.',
      details: {
        type: 'cluster-admin-binding',
        roleName,
        subjectCount: subjects.length,
        subjects: names,
      },
    });
  }

  if (binding.kind === 'ClusterRoleBinding') {
    issues.push({
      severity: 'medium',
      title: 'Cluster-Wide Binding',
      description: 'This ClusterRoleBinding grants permissions across all namespaces.',
      details: {
        type: 'cluster-binding',
        subjectCount: subjects.length,
        subjects: names,
        ...withRoleName,
      },
    });
  }

  const wildcards = subjects.filter(s => s.name.includes('*'));
  if (wildcards.length > 0) {
    issues.push({
      severity: 'critical-destructive',
      title: 'Wildcard Subject',
      description:
        'This binding uses wildcard in subject names, which may grant unintended access.',
      details: {
        type: 'wildcard-subject',
        subjects: wildcards.map(s => `${s.kind}:${s.name}`),
        ...withRoleName,
      },
    });
  }

  const hasGroup = (name: string) => subjects.some(s => s.kind === 'Group' && s.name === name);

  if (hasGroup('system:authenticated')) {
    issues.push({
      severity: 'critical-destructive',
      title: 'All Authenticated Users',
      description: 'This binding grants permissions to all authenticated users in the cluster.',
      details: {
        type: 'authenticated-group',
        groupName: 'system:authenticated',
        subjects: ['Group:system:authenticated'],
        ...withRoleName,
      },
    });
  }

  if (hasGroup('system:unauthenticated')) {
    issues.push({
      severity: 'critical-destructive',
      title: 'Unauthenticated Access',
      description:
        'This binding grants permissions to unauthenticated users, a serious security risk.',
      details: {
        type: 'unauthenticated-group',
        groupName: 'system:unauthenticated',
        subjects: ['Group:system:unauthenticated'],
        ...withRoleName,
      },
    });
  }

  if (role) issues.push(...analyzeRoleSecurity(role));
  return issues;
}
