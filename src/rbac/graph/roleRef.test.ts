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
import { indexRoles, resolveRoleRef } from './roleRef';

const clusterRole = { kind: 'ClusterRole', cluster: 'a', name: 'view', rules: [] };
const role = { kind: 'Role', cluster: 'a', namespace: 'demo', name: 'view', rules: [] };
const index = indexRoles([clusterRole, role]);

describe('resolveRoleRef', () => {
  it('finds a Role in the namespace of the binding', () => {
    const binding = { cluster: 'a', namespace: 'demo', roleRef: { kind: 'Role', name: 'view' } };
    expect(resolveRoleRef(binding, index)).toBe(role);
  });

  it('finds a ClusterRole even from a namespaced binding', () => {
    const binding = {
      cluster: 'a',
      namespace: 'demo',
      roleRef: { kind: 'ClusterRole', name: 'view' },
    };
    expect(resolveRoleRef(binding, index)).toBe(clusterRole);
  });

  it('does not cross namespaces or clusters', () => {
    const roleRef = { kind: 'Role', name: 'view' };
    expect(resolveRoleRef({ cluster: 'a', namespace: 'other', roleRef }, index)).toBeUndefined();
    expect(resolveRoleRef({ cluster: 'b', namespace: 'demo', roleRef }, index)).toBeUndefined();
    expect(resolveRoleRef({ cluster: 'a', namespace: 'demo' }, index)).toBeUndefined();
  });
});
