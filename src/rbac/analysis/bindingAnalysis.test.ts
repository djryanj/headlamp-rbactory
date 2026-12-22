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

import { describe, expect, it } from 'vitest';
import type { BindingLike, RoleLike, Subject } from '../types';
import { analyzeBindingSecurity } from './bindingAnalysis';

const user = (name: string): Subject => ({ kind: 'User', name });
const group = (name: string): Subject => ({ kind: 'Group', name });

const binding = (
  subjects: Subject[] | undefined,
  extra: Partial<BindingLike> = {}
): BindingLike => ({
  kind: 'RoleBinding',
  roleRef: { kind: 'Role', name: 'reader' },
  subjects,
  ...extra,
});
const types = (b: BindingLike, role?: RoleLike) =>
  analyzeBindingSecurity(b, role).map(i => i.details.type);

describe('analyzeBindingSecurity', () => {
  it('finds nothing in a RoleBinding of a named user to an ordinary role', () => {
    expect(types(binding([user('ann')]))).toEqual([]);
    expect(types(binding(undefined))).toEqual([]);
  });

  it('flags a binding to cluster-admin, whatever the kind of the binding', () => {
    const issues = analyzeBindingSecurity(
      binding([user('ann'), group('ops')], {
        roleRef: { kind: 'ClusterRole', name: 'cluster-admin' },
      })
    );
    expect(issues).toEqual([
      {
        severity: 'critical-destructive',
        title: 'Cluster Admin Binding',
        description: 'This binding grants cluster-admin privileges, full control over the cluster.',
        details: {
          type: 'cluster-admin-binding',
          roleName: 'cluster-admin',
          subjectCount: 2,
          subjects: ['User:ann', 'Group:ops'],
        },
      },
    ]);
  });

  it('notes that a ClusterRoleBinding is cluster-wide', () => {
    const [issue] = analyzeBindingSecurity(binding([user('ann')], { kind: 'ClusterRoleBinding' }));
    expect(issue.severity).toBe('medium');
    expect(issue.details).toEqual({
      type: 'cluster-binding',
      subjectCount: 1,
      subjects: ['User:ann'],
      roleName: 'reader',
    });
  });

  it('omits roleName when there is no roleRef', () => {
    const [issue] = analyzeBindingSecurity({ kind: 'ClusterRoleBinding' });
    expect(issue.details).toEqual({ type: 'cluster-binding', subjectCount: 0, subjects: [] });
  });

  it('flags any subject name containing an asterisk', () => {
    const [issue] = analyzeBindingSecurity(binding([user('ann'), user('team-*'), group('*')]));
    expect(issue.severity).toBe('critical-destructive');
    expect(issue.details).toMatchObject({
      type: 'wildcard-subject',
      subjects: ['User:team-*', 'Group:*'],
    });
  });

  it('flags the authenticated and unauthenticated groups', () => {
    const b = binding([group('system:authenticated'), group('system:unauthenticated')]);
    expect(types(b)).toEqual(['authenticated-group', 'unauthenticated-group']);
    expect(analyzeBindingSecurity(b).map(i => i.severity)).toEqual([
      'critical-destructive',
      'critical-destructive',
    ]);
  });

  it('only counts those names when the subject is a Group', () => {
    expect(types(binding([user('system:authenticated')]))).toEqual([]);
  });

  it("appends the role's issues after the binding's", () => {
    const role = { kind: 'Role', rules: [{ resources: ['secrets'], verbs: ['get'] }] };
    expect(types(binding([user('ann')], { kind: 'ClusterRoleBinding' }), role)).toEqual([
      'cluster-binding',
      'sensitive-resources',
    ]);
  });
});
