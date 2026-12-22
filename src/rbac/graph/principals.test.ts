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

// Section 7 and F1 of docs/security-analysis-rules.md.

import { describe, expect, it } from 'vitest';
import type { PolicyRule, Subject } from '../types';
import { listPrincipals, PrincipalBinding } from './principals';
import { IndexedRole, indexRoles } from './roleRef';

const rule = (resources: string, verbs: string, group = ''): PolicyRule => ({
  apiGroups: [group],
  resources: [resources],
  verbs: verbs.split(','),
});
const clusterRole = (name: string, ...rules: PolicyRule[]): IndexedRole => ({
  kind: 'ClusterRole',
  name,
  rules,
});
const index = indexRoles([
  clusterRole('view', rule('pods', 'get')),
  clusterRole('delete', rule('pods', 'delete')),
  clusterRole('bind', rule('clusterroles', 'bind', 'rbac.authorization.k8s.io')),
  clusterRole('write-bindings', rule('rolebindings', 'create', 'rbac.authorization.k8s.io')),
  clusterRole(
    'both',
    rule('clusterroles', 'bind', 'rbac.authorization.k8s.io'),
    rule('rolebindings', 'create', 'rbac.authorization.k8s.io')
  ),
  { kind: 'Role', namespace: 'demo', name: 'r', rules: [rule('secrets', 'get')] },
  { kind: 'Role', namespace: 'other', name: 'r', rules: [rule('pods', 'delete')] },
]);

const user = (name: string): Subject => ({ kind: 'User', name });
const group = (name: string): Subject => ({ kind: 'Group', name });
const sa = (name: string, namespace?: string): Subject => ({
  kind: 'ServiceAccount',
  name,
  namespace,
});

let count = 0;
/** A RoleBinding in `namespace`, or a ClusterRoleBinding without one. */
const bind = (
  role: string,
  subjects: Subject[],
  namespace?: string,
  extra: Partial<PrincipalBinding> = {}
): PrincipalBinding => ({
  kind: namespace ? 'RoleBinding' : 'ClusterRoleBinding',
  name: `b${count++}`,
  namespace,
  roleRef: { kind: role === 'r' ? 'Role' : 'ClusterRole', name: role },
  subjects,
  ...extra,
});

const principal = (bindings: PrincipalBinding[], name: string) => {
  const found = listPrincipals(bindings, index).filter(p => p.name === name);
  expect(found).toHaveLength(1);
  return found[0];
};
/** The principals that bindings name, without the one P6 always adds. */
const named = (bindings: PrincipalBinding[]) =>
  listPrincipals(bindings, index).filter(p => p.name !== 'system:masters');
const ids = (p: ReturnType<typeof principal>) => p.rating.findings.map(f => f.id);

describe('listPrincipals', () => {
  it('P1 adds what a ServiceAccount gets through its implicit groups', () => {
    const p = principal(
      [
        bind('view', [sa('a', 'ns')]),
        bind('delete', [group('system:serviceaccounts')]),
        bind('r', [group('system:serviceaccounts:ns')], 'demo'),
        bind('bind', [group('system:authenticated')]),
        bind('write-bindings', [group('system:serviceaccounts:elsewhere')]),
      ],
      'a'
    );
    expect(p.grants.map(g => g.via)).toEqual([
      undefined,
      'system:serviceaccounts',
      'system:serviceaccounts:ns',
      'system:authenticated',
    ]);
    expect(p.bindings).toHaveLength(1);
    expect(p.rating.level).toBe('critical-sensitive');
  });

  it('P1 gives a user the authenticated group, and anonymous the unauthenticated one', () => {
    const bindings = [
      bind('view', [user('ann'), user('system:anonymous')]),
      bind('delete', [group('system:authenticated')]),
      bind('bind', [group('system:unauthenticated')]),
    ];
    expect(ids(principal(bindings, 'ann'))).toEqual(['R17', 'R22']);
    expect(ids(principal(bindings, 'system:anonymous'))).toEqual(['B01', 'R09', 'R22']);
  });

  it('P3 treats the ServiceAccount user name as the ServiceAccount', () => {
    const p = principal(
      [bind('view', [sa('a', 'ns')]), bind('delete', [user('system:serviceaccount:ns:a')])],
      'a'
    );
    expect(p).toMatchObject({ kind: 'ServiceAccount', namespace: 'ns' });
    expect(p.bindings).toHaveLength(2);
  });

  it('P3 defaults a namespace in a RoleBinding and matches nothing without one', () => {
    expect(principal([bind('view', [sa('a')], 'demo')], 'a').namespace).toBe('demo');
    expect(named([bind('view', [sa('a')])])).toEqual([]);
  });

  it('P4 combines cluster-wide and namespaced grants, but not two namespaces', () => {
    const together = [bind('bind', [user('ann')]), bind('write-bindings', [user('ann')], 'demo')];
    const apart = [
      bind('bind', [user('ann')], 'one'),
      bind('write-bindings', [user('ann')], 'two'),
    ];
    expect(principal(together, 'ann').combinations).toMatchObject([
      { namespace: 'demo', findings: [{ id: 'C1' }] },
    ]);
    expect(ids(principal(apart, 'ann'))).not.toContain('C1');
  });

  it('keeps Roles of one name apart and records the scope of each grant', () => {
    const p = principal(
      [bind('r', [user('ann')], 'demo'), bind('r', [user('ann')], 'other')],
      'ann'
    );
    expect(p.grants.map(g => [g.namespace, g.findings[0].id])).toEqual([
      ['demo', 'R04'],
      ['other', 'R17'],
    ]);
    expect(p.rating.level).toBe('critical-sensitive');
  });

  it('P5 is incomplete when a role is missing', () => {
    const p = principal([bind('gone', [user('ann')])], 'ann');
    expect(p.rating).toEqual({ level: 'safe', findings: [], complete: false });
  });

  it('P5 is incomplete only in a cluster where something could not be listed', () => {
    const principals = named([
      bind('view', [user('ann')], undefined, { cluster: 'x' }),
      bind('view', [user('ann')], undefined, { cluster: 'y' }),
    ]);
    expect(principals.every(p => !p.rating.complete)).toBe(true); // no role in x or y
    const [p] = listPrincipals([bind('view', [user('ann')])], index, { isListed: () => false });
    expect(p.rating.complete).toBe(false);
  });

  it('F1 is built-in only if every binding naming it is', () => {
    const builtIn = bind('view', [user('ann')], undefined, { builtIn: true });
    expect(principal([builtIn], 'ann').builtIn).toBe(true);
    expect(principal([builtIn, bind('delete', [user('ann')])], 'ann').builtIn).toBe(false);
  });

  it('P6 lists system:masters as critical even when nothing binds it', () => {
    const p = principal([], 'system:masters');
    expect(p).toMatchObject({ kind: 'Group', bindings: [], builtIn: true });
    expect(p.ownFindings).toMatchObject([{ id: 'B04', level: 'critical-destructive' }]);
    expect(p.rating.level).toBe('critical-destructive');
    expect(ids(p)).toEqual(['B04']);
  });

  it('P6 keeps B04 alongside what system:masters is bound to, once per cluster', () => {
    const bindings = [
      bind('view', [group('system:masters')], undefined, { cluster: 'x' }),
      bind('view', [user('ann')], undefined, { cluster: 'y' }),
    ];
    const masters = listPrincipals(bindings, index).filter(p => p.name === 'system:masters');
    expect(masters.map(p => [p.cluster, p.rating.level, p.grants.length])).toEqual([
      ['x', 'critical-destructive', 1],
      ['y', 'critical-destructive', 0],
    ]);
  });

  it('P7 carries B02 on the group itself, not on each member', () => {
    const bindings = [bind('delete', [group('system:authenticated')]), bind('view', [user('ann')])];
    const everyone = principal(bindings, 'system:authenticated');
    expect(everyone.ownFindings).toMatchObject([{ id: 'B02', level: 'high' }]);
    expect(everyone.rating.level).toBe('high');
    expect(principal(bindings, 'ann').ownFindings).toEqual([]);
  });

  it.each([
    ['B01', group('system:unauthenticated')],
    ['B01', user('system:anonymous')],
    ['B03', group('system:serviceaccounts:ns')],
    ['B06', user('a*')],
  ])('P7 %s, low without significant permissions', (id, subject) => {
    const p = principal([bind('view', [subject])], subject.name);
    expect(p.ownFindings).toMatchObject([{ id, level: 'low' }]);
  });

  it('P4 names the grants a combination comes from', () => {
    const p = principal(
      [bind('bind', [user('ann')]), bind('write-bindings', [user('ann')], 'demo')],
      'ann'
    );
    expect(p.combinations[0].sources.map(g => g.role?.name)).toEqual(['bind', 'write-bindings']);
  });

  it('P4 does not repeat a combination that one role already has', () => {
    const p = principal([bind('both', [user('ann')])], 'ann');
    expect(p.grants[0].findings.map(f => f.id)).toContain('C1');
    expect(p.combinations).toEqual([]);
  });

  it('P6 lists system:masters in a selected cluster whose bindings are unknown', () => {
    const masters = listPrincipals(
      [bind('view', [user('ann')], undefined, { cluster: 'x' })],
      index,
      {
        clusters: ['x', 'y'],
        isListed: cluster => cluster !== 'y',
      }
    ).filter(p => p.name === 'system:masters');
    expect(masters.map(p => [p.cluster, p.rating.complete])).toEqual([
      ['x', true],
      ['y', false],
    ]);
  });

  it('keeps clusters apart', () => {
    const principals = named([
      bind('view', [user('ann')], undefined, { cluster: 'x' }),
      bind('view', [user('ann')], undefined, { cluster: 'y' }),
    ]);
    expect(principals.map(p => p.cluster)).toEqual(['x', 'y']);
  });

  it('handles thousands of bindings quickly', () => {
    const roles = Array.from(
      { length: 2000 },
      (_, i): IndexedRole => ({
        kind: 'Role',
        namespace: 'demo',
        name: `r${i}`,
        rules: [rule('secrets', 'get')],
      })
    );
    const bindings = Array.from(
      { length: 5000 },
      (_, i): PrincipalBinding => ({
        kind: 'RoleBinding',
        name: `b${i}`,
        namespace: 'demo',
        roleRef: { kind: 'Role', name: `r${i % 2000}` },
        subjects: [user(`u${i % 1000}`), group('all')],
      })
    );
    const start = performance.now();
    expect(listPrincipals(bindings, indexRoles(roles))).toHaveLength(1002);
    expect(performance.now() - start).toBeLessThan(2000);
  });
});
