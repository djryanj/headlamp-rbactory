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
import { listPrincipals, Principal, PrincipalBinding } from './principals';
import { IndexedRole, indexRoles } from './roleRef';

const role = (namespace: string, name: string, verbs: string[]): IndexedRole => ({
  kind: 'Role',
  namespace,
  name,
  rules: [{ resources: ['secrets'], verbs }],
});
const viewer: IndexedRole = {
  kind: 'ClusterRole',
  name: 'viewer',
  rules: [{ resources: ['pods'], verbs: ['get'] }],
};
const ann = { kind: 'User', name: 'ann' };

const binding = (
  name: string,
  roleRef: { kind: string; name: string },
  extra: Partial<PrincipalBinding> = {}
): PrincipalBinding => ({
  kind: 'RoleBinding',
  name,
  namespace: 'demo',
  roleRef,
  subjects: [ann],
  ...extra,
});

const only = (principals: Principal[]) => {
  expect(principals).toHaveLength(1);
  return principals[0];
};

describe('listPrincipals', () => {
  it('collects the bindings and roles of each subject', () => {
    const principals = listPrincipals(
      [
        binding('a', { kind: 'ClusterRole', name: 'viewer' }),
        binding('b', { kind: 'ClusterRole', name: 'viewer' }, { namespace: 'other' }),
      ],
      indexRoles([viewer])
    );
    const p = only(principals);
    expect(p.bindings.map(b => b.name)).toEqual(['a', 'b']);
    expect(p.roles).toEqual([viewer]);
    expect(p.missingRoles).toBe(false);
  });

  it('keeps Roles of the same name in different namespaces apart', () => {
    const index = indexRoles([role('demo', 'r', ['get']), role('other', 'r', ['delete'])]);
    const p = only(
      listPrincipals(
        [
          binding('a', { kind: 'Role', name: 'r' }),
          binding('b', { kind: 'Role', name: 'r' }, { namespace: 'other' }),
        ],
        index
      )
    );
    expect(p.roles).toHaveLength(2);
    expect(p.risk.level).toBe('critical-destructive');
  });

  it('tells service accounts apart by namespace, defaulting to that of the binding', () => {
    const sa = (namespace?: string) => ({ kind: 'ServiceAccount', name: 'ci', namespace });
    const roleRef = { kind: 'ClusterRole', name: 'viewer' };
    const principals = listPrincipals(
      [
        binding('a', roleRef, { subjects: [sa()] }),
        binding('b', roleRef, { subjects: [sa('demo')] }),
        binding('c', roleRef, { subjects: [sa('other')] }),
      ],
      indexRoles([viewer])
    );
    expect(principals.map(p => [p.namespace, p.bindings.length])).toEqual([
      ['demo', 2],
      ['other', 1],
    ]);
  });

  it('keeps clusters apart', () => {
    const roleRef = { kind: 'ClusterRole', name: 'viewer' };
    const principals = listPrincipals(
      [binding('a', roleRef, { cluster: 'x' }), binding('a', roleRef, { cluster: 'y' })],
      indexRoles([])
    );
    expect(principals.map(p => p.cluster)).toEqual(['x', 'y']);
  });

  it('records roles it could not read', () => {
    const p = only(listPrincipals([binding('a', { kind: 'Role', name: 'gone' })], indexRoles([])));
    expect(p.missingRoles).toBe(true);
    expect(p.roles).toEqual([]);
  });

  it('calls a ClusterRole cluster-wide only if a ClusterRoleBinding grants it', () => {
    const types = (kind: string) =>
      only(
        listPrincipals(
          [binding('a', { kind: 'ClusterRole', name: 'viewer' }, { kind })],
          indexRoles([viewer])
        )
      ).risk.issues.map(i => i.details.type);
    expect(types('RoleBinding')).toEqual([]);
    expect(types('ClusterRoleBinding')).toEqual(['cluster-scope']);
  });

  it('handles thousands of bindings quickly', () => {
    const roles = Array.from({ length: 2000 }, (_, i) => role('demo', `r${i}`, ['get']));
    const bindings = Array.from({ length: 5000 }, (_, i) =>
      binding(
        `b${i}`,
        { kind: 'Role', name: `r${i % 2000}` },
        {
          subjects: [
            { kind: 'User', name: `u${i % 1000}` },
            { kind: 'Group', name: 'all' },
          ],
        }
      )
    );
    const start = performance.now();
    const principals = listPrincipals(bindings, indexRoles(roles));
    expect(principals).toHaveLength(1001);
    expect(performance.now() - start).toBeLessThan(1000);
  });
});
