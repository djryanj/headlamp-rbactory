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

// Section 8 of docs/security-analysis-rules.md.

import { describe, expect, it } from 'vitest';
import type { PolicyRule, Subject } from '../types';
import type { PrincipalBinding } from './principals';
import { IndexedRole, indexRoles } from './roleRef';
import { AccessQuery, whoCan } from './whoCan';

const rule = (resources: string, verbs: string, extra: PolicyRule = {}): PolicyRule => ({
  apiGroups: [''],
  resources: resources.split(' '),
  verbs: verbs.split(' '),
  ...extra,
});
const user = (name: string): Subject => ({ kind: 'User', name });
const role = (name: string, rules: PolicyRule[], namespace?: string): IndexedRole => ({
  kind: namespace ? 'Role' : 'ClusterRole',
  name,
  namespace,
  rules,
});
const bind = (
  roleName: string,
  subjects: Subject[],
  namespace?: string,
  kind = 'ClusterRole'
): PrincipalBinding => ({
  kind: namespace ? 'RoleBinding' : 'ClusterRoleBinding',
  name: `${roleName}-binding`,
  namespace,
  roleRef: { kind, name: roleName },
  subjects,
});

const ask = (roles: IndexedRole[], bindings: PrincipalBinding[], query: Partial<AccessQuery>) =>
  whoCan(bindings, indexRoles(roles), { group: '', resource: 'secrets', ...query });
/** The answer as "name verbs", without system:masters. */
const answer = (...args: Parameters<typeof ask>) =>
  ask(...args)
    .entries.filter(e => e.name !== 'system:masters')
    .map(e => `${e.name} ${e.verbs.join(',')}`);
const findingIds = (result: ReturnType<typeof ask>, name: string) =>
  result.entries.find(e => e.name === name)!.rating.findings.map(f => `${f.id} ${f.level}`);

describe('W1 matching the resource', () => {
  const roles = [
    role('reader', [rule('secrets', 'get list')]),
    role('other-group', [rule('secrets', 'get', { apiGroups: ['example.com'] })]),
    role('pods', [rule('pods', 'get')]),
    role('any', [rule('*', 'delete', { apiGroups: ['*'] })]),
    role('subresource', [rule('*/exec', 'create')]),
  ];
  const bindings = roles.map(r => bind(r.name, [user(r.name)]));

  it('lists the subjects with a matching rule, and their verbs', () => {
    expect(answer(roles, bindings, {})).toEqual(['any delete', 'reader get,list']);
  });

  it('matches a subresource by */<subresource>', () => {
    expect(answer(roles, bindings, { resource: 'pods/exec' })).toEqual([
      'subresource create',
      'any delete',
    ]);
  });

  it('can ask for one verb', () => {
    expect(answer(roles, bindings, { verb: 'list' })).toEqual(['reader list']);
  });

  it('shows a * verb as written, and narrows it to the verb asked for', () => {
    const all = [role('all', [rule('secrets', '*')])];
    const b = [bind('all', [user('ann')])];
    expect(answer(all, b, {})).toEqual(['ann *']);
    expect(answer(all, b, { verb: 'delete' })).toEqual(['ann delete']);
  });
});

describe('W2 scope', () => {
  const roles = [role('r', [rule('secrets nodes', 'get')])];
  const bindings = [
    bind('r', [user('everywhere')]),
    bind('r', [user('in-a')], 'a'),
    bind('r', [user('in-b')], 'b'),
  ];

  it('includes RoleBindings for a namespaced resource', () => {
    expect(answer(roles, bindings, {})).toEqual(['everywhere get', 'in-a get', 'in-b get']);
  });

  it('keeps to the namespace asked about', () => {
    expect(answer(roles, bindings, { namespace: 'a' })).toEqual(['everywhere get', 'in-a get']);
  });

  it('leaves RoleBindings out for a cluster-scoped resource', () => {
    expect(answer(roles, bindings, { resource: 'nodes', namespace: 'a' })).toEqual([
      'everywhere get',
    ]);
  });

  it('includes the RoleBinding of the Namespace object asked about, with its verbs only', () => {
    const all = [role('r', [rule('namespaces', '*')])];
    const b = [bind('r', [user('in-a')], 'a'), bind('r', [user('in-b')], 'b')];
    expect(answer(all, b, { resource: 'namespaces', name: 'a' })).toEqual([
      'in-a get,watch,update,patch,delete',
    ]);
  });

  it('reaches only the own Namespace through a rule with resourceNames', () => {
    const named = [role('r', [rule('namespaces', 'get', { resourceNames: ['b'] })])];
    expect(answer(named, [bind('r', [user('in-a')], 'a')], { resource: 'namespaces' })).toEqual([]);
  });

  it('includes bind on clusterroles through a RoleBinding', () => {
    const rbac = 'rbac.authorization.k8s.io';
    const all = [role('r', [rule('clusterroles', '*', { apiGroups: [rbac] })])];
    const b = [bind('r', [user('in-a')], 'a')];
    expect(answer(all, b, { group: rbac, resource: 'clusterroles' })).toEqual(['in-a bind']);
  });
});

describe('W3 object names', () => {
  const roles = [role('r', [rule('secrets', 'get create', { resourceNames: ['one'] })])];
  const bindings = [bind('r', [user('ann')])];

  it('counts a named rule without a name, and says which names', () => {
    const [entry] = ask(roles, bindings, {}).entries.filter(e => e.name === 'ann');
    expect(entry.verbs).toEqual(['get']);
    expect(entry.grants[0].names).toEqual(['one']);
  });

  it('counts it only for its own names', () => {
    expect(answer(roles, bindings, { name: 'one' })).toEqual(['ann get']);
    expect(answer(roles, bindings, { name: 'two' })).toEqual([]);
  });
});

describe('W4 subjects', () => {
  const roles = [role('r', [rule('secrets', 'get')])];

  it('always lists system:masters, with every verb', () => {
    const result = ask(roles, [], {});
    expect(result.entries.map(e => [e.name, e.verbs, e.builtIn])).toEqual([
      ['system:masters', ['*'], true],
    ]);
    expect(findingIds(result, 'system:masters')).toEqual(['B04 critical-destructive']);
  });

  it('lists a group itself, not its members', () => {
    const bindings = [
      bind('r', [{ kind: 'Group', name: 'system:authenticated' }]),
      bind('other', [user('ann')]),
    ];
    expect(answer(roles, bindings, {})).toEqual(['system:authenticated get']);
  });

  it('identifies subjects as P3 does', () => {
    const bindings = [
      bind('r', [user('system:serviceaccount:a:robot')]),
      bind('r', [{ kind: 'ServiceAccount', name: 'robot' }], 'a'),
    ];
    const [entry] = ask(roles, bindings, {}).entries.filter(e => e.name === 'robot');
    expect([entry.kind, entry.namespace, entry.grants.length]).toEqual(['ServiceAccount', 'a', 2]);
  });
});

describe('W6 findings rate this access', () => {
  it('reports only what concerns the resource, with the rule as written', () => {
    const written = rule('secrets configmaps', 'get delete');
    const roles = [role('r', [written, rule('nodes/proxy', 'get')])];
    const result = ask(roles, [bind('r', [user('ann')])], {});
    expect(findingIds(result, 'ann')).toEqual([
      'R16 critical-destructive',
      'R04 critical-sensitive',
    ]);
    const entry = result.entries.find(e => e.name === 'ann')!;
    expect(entry.grants[0].findings[0].rules).toEqual([written]);
    expect(entry.grants[0].rules).toEqual([written]);
  });

  it('never reports R01', () => {
    const roles = [role('god', [rule('*', '*', { apiGroups: ['*'] })])];
    const ids = findingIds(ask(roles, [bind('god', [user('ann')])], {}), 'ann');
    expect(ids).toContain('R04 critical-sensitive');
    expect(ids.join()).not.toContain('R01');
  });

  it('judges B02 by this access', () => {
    const roles = [role('r', [rule('pods', 'get'), rule('secrets', 'delete')])];
    const bindings = [bind('r', [{ kind: 'Group', name: 'system:authenticated' }])];
    const reading = ask(roles, bindings, { resource: 'pods' });
    expect(findingIds(reading, 'system:authenticated')).toEqual(['B02 low', 'R22 low']);
  });
});

describe('W7 what could not be read', () => {
  const roles = [role('r', [rule('secrets', 'get')])];
  const gone = bind('gone', [user('ann'), user('bob')]);
  const bindings = [bind('r', [user('ann')]), gone];

  it('names the bindings whose role is not available, and marks their subjects', () => {
    const result = ask(roles, bindings, {});
    expect(result.unresolved).toEqual([gone]);
    expect(result.entries.find(e => e.name === 'ann')!.rating.complete).toBe(false);
    expect(result.entries.map(e => e.name)).not.toContain('bob');
  });

  it('leaves out bindings that could not apply', () => {
    const elsewhere = bind('gone', [user('ann')], 'b', 'Role');
    expect(ask(roles, [elsewhere], { namespace: 'a' }).unresolved).toEqual([]);
    expect(ask(roles, [elsewhere], { resource: 'nodes' }).unresolved).toEqual([]);
  });

  it('marks everything from a cluster with an unreadable list', () => {
    const result = whoCan(
      bindings.slice(0, 1),
      indexRoles(roles),
      { group: '', resource: 'secrets' },
      { isListed: () => false }
    );
    expect(result.entries.every(e => !e.rating.complete)).toBe(true);
  });
});

describe('what a row claims', () => {
  it('F1 is built-in only if every binding naming the subject is', () => {
    const roles = [role('pods', [rule('pods', 'get')]), role('r', [rule('secrets', 'get')])];
    const bindings = [{ ...bind('pods', [user('ann')]), builtIn: true }, bind('r', [user('ann')])];
    const [entry] = ask(roles, bindings, { resource: 'pods' }).entries.filter(
      e => e.name === 'ann'
    );
    expect(entry.builtIn).toBe(false);
  });

  it('W5 leaves out verbs that grant nothing', () => {
    const roles = [
      role('inert', [rule('secrets', 'impersonate:* impersonate-on:* impersonate:serviceaccount')]),
    ];
    expect(answer(roles, [bind('inert', [user('ann')])], {})).toEqual([]);
  });

  it('W6 does not report how the rule is written', () => {
    const roles = [role('r', [rule('configmaps', '*')])];
    const ids = findingIds(
      ask(roles, [bind('r', [user('ann')])], { resource: 'configmaps' }),
      'ann'
    );
    expect(ids.join()).not.toContain('R15');
  });

  it('W7 keeps, for each subject, the bindings it could not follow', () => {
    const gone = bind('gone', [user('ann')]);
    const result = ask([role('r', [rule('secrets', 'get')])], [bind('r', [user('ann')]), gone], {});
    expect(result.entries.find(e => e.name === 'ann')!.missing).toEqual([gone]);
  });
});
