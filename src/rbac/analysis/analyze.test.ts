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

// Each case is taken from docs/security-analysis-rules.md and named by rule ID.

import { describe, expect, it } from 'vitest';
import type { PolicyRule, RoleLike, Subject } from '../types';
import { analyzeRole, analyzeRules, assessBinding, Scope } from './analyze';

/** `rule('apps', 'deployments', 'get,list')`; a name makes it limited to named objects. */
const rule = (group: string, resources: string, verbs: string, names?: string): PolicyRule => ({
  apiGroups: group.split(','),
  resources: resources.split(','),
  verbs: verbs.split(','),
  ...(names ? { resourceNames: names.split(',') } : {}),
});
const core = (resources: string, verbs: string, names?: string) =>
  rule('', resources, verbs, names);
const url = (path: string, verbs: string): PolicyRule => ({
  nonResourceURLs: [path],
  verbs: verbs.split(','),
});
const RBAC = 'rbac.authorization.k8s.io';
const CERTS = 'certificates.k8s.io';

const found = (rules: PolicyRule[], scope: Scope = 'cluster') =>
  analyzeRules(rules, scope).map(f => `${f.id} ${f.level}`);

const CD = 'critical-destructive';
const CS = 'critical-sensitive';

type Case = [string, PolicyRule[], string[]];

const cases: Record<string, Case[]> = {
  matching: [
    [
      'M1 a "*" verb matches',
      [core('secrets', '*')],
      [`R16 ${CD}`, `R04 ${CS}`, 'R15 high', 'R21 medium'],
    ],
    ['M2 another group is another resource', [rule('foo.io', 'secrets', 'get')], ['R22 low']],
    ['M2 a "*" group matches', [rule('*', 'secrets', 'get')], [`R04 ${CS}`, 'R22 low']],
    ['M3 a resource does not match its subresource', [core('pods', 'get')], ['R22 low']],
    ['M3 "*/sub" matches the subresource', [core('*/exec', 'create')], ['R07 high', 'R21 medium']],
    ['M4 named create grants nothing', [core('configmaps', 'create', 'one')], []],
    ['M4 named deletecollection grants nothing', [core('pods', 'deletecollection', 'one')], []],
    [
      'M4 named create on a subresource counts',
      [core('pods/exec', 'create', 'one')],
      ['R07 medium'],
    ],
  ],
  cluster: [
    ['R01 full control, alone', [rule('*', '*', '*')], [`R01 ${CD}`]],
    ['R02 get on nodes/proxy', [core('nodes/proxy', 'get')], [`R02 ${CD}`]],
    ['R02 named stays', [core('nodes/proxy', 'get', 'n1')], [`R02 ${CD}`]],
    ['R03 impersonate users and groups', [core('users,groups', 'impersonate')], [`R03 ${CD}`]],
    ['R03 named is high', [core('users', 'impersonate', 'ann')], ['R03 high']],
    [
      'R03 naming system:masters stays',
      [core('groups', 'impersonate', 'system:masters')],
      [`R03 ${CD}`],
    ],
  ],
  secrets: [
    ['R04 get', [core('secrets', 'get')], [`R04 ${CS}`]],
    ['R04 patch returns the Secret', [core('secrets', 'patch')], [`R04 ${CS}`]],
    ['R04 named stays', [core('secrets', 'get', 'one')], [`R04 ${CS}`]],
    ['create on secrets only changes', [core('secrets', 'create')], ['R21 medium']],
    ['R05 tokens', [core('serviceaccounts/token', 'create')], [`R05 ${CS}`]],
  ],
  escalation: [
    ['R06 create pods', [core('pods', 'create')], ['R06 high']],
    ['R06 patch pods', [core('pods', 'patch')], ['R06 high']],
    ['R06 patch deployments', [rule('apps', 'deployments', 'patch')], ['R06 high']],
    ['R06 create cronjobs', [rule('batch', 'cronjobs', 'create')], ['R06 high']],
    ['R06 named is medium', [core('pods', 'patch', 'one')], ['R06 medium']],
    ['R07 exec', [core('pods/exec', 'create')], ['R07 high']],
    ['R07 ephemeral containers', [core('pods/ephemeralcontainers', 'patch')], ['R07 high']],
    ['R08 serviceaccounts', [core('serviceaccounts', 'impersonate')], ['R08 high']],
    [
      'R08 extras',
      [rule('authentication.k8s.io', 'userextras/scopes', 'impersonate')],
      ['R08 high'],
    ],
    ['R09 bind', [rule(RBAC, 'clusterroles', 'bind')], ['R09 high']],
    ['R10 escalate', [rule(RBAC, 'roles', 'escalate')], ['R10 high']],
    ['R11 create bindings', [rule(RBAC, 'rolebindings', 'create')], ['R11 high']],
    ['R11 delete is only a deletion', [rule(RBAC, 'rolebindings', 'delete')], ['R17 medium']],
    ['R12 approval', [rule(CERTS, 'certificatesigningrequests/approval', 'update')], ['R12 high']],
    [
      'R25 signers, named or not',
      [rule(CERTS, 'signers', 'approve', 'example.com/*')],
      ['R25 high'],
    ],
    ['R13 create volumes', [core('persistentvolumes', 'create')], ['R13 high']],
    [
      'R14 webhooks',
      [rule('admissionregistration.k8s.io', 'mutatingwebhookconfigurations', 'patch')],
      ['R14 high'],
    ],
    [
      'R14 delete is R14, not R17',
      [rule('admissionregistration.k8s.io', 'validatingadmissionpolicies', 'delete')],
      ['R14 high'],
    ],
    [
      'R26 constrained impersonation',
      [rule('authentication.k8s.io', 'users', 'impersonate:user-info')],
      ['R26 high'],
    ],
  ],
  changes: [
    ['R16 delete volume claims', [core('persistentvolumeclaims', 'delete')], [`R16 ${CD}`]],
    ['R16 named is medium', [core('namespaces', 'delete', 'one')], ['R16 medium']],
    ['R17 delete pods', [core('pods', 'delete')], ['R17 medium']],
    ['R18 patch namespaces', [core('namespaces', 'patch')], ['R18 medium']],
    ['R19 port-forward', [core('pods/portforward', 'create')], ['R19 medium']],
    ['R20 read configmaps', [core('configmaps', 'get')], ['R20 medium']],
    ['R21 update services', [core('services', 'update')], ['R21 medium']],
    ['R22 read serviceaccounts', [core('serviceaccounts', 'get')], ['R22 low']],
    [
      'R23 self review',
      [rule('authorization.k8s.io', 'selfsubjectaccessreviews', 'create')],
      ['R23 low'],
    ],
    ['R23 token review', [rule('authentication.k8s.io', 'tokenreviews', 'create')], ['R23 low']],
    ['R24 get a URL', [url('/metrics', 'get')], ['R24 low']],
    ['R24 get logs', [url('/logs/*', 'get')], ['R24 medium']],
    ['R24 get everything', [url('*', 'get')], ['R24 medium']],
    ['R24 any verb on a URL', [url('/healthz', '*')], ['R24 medium']],
  ],
  combinations: [
    [
      'C1 bind and create bindings',
      [rule(RBAC, 'clusterroles', 'bind'), rule(RBAC, 'clusterrolebindings', 'create')],
      [`C1 ${CD}`, 'R09 high', 'R11 high'],
    ],
    [
      'C1 patch counts',
      [rule(RBAC, 'roles', 'bind'), rule(RBAC, 'rolebindings', 'patch')],
      [`C1 ${CD}`, 'R09 high', 'R11 high'],
    ],
    [
      'C1 named bind is high',
      [rule(RBAC, 'clusterroles', 'bind', 'view'), rule(RBAC, 'rolebindings', 'create')],
      ['C1 high', 'R11 high', 'R09 medium'],
    ],
    [
      'C2 escalate and update roles',
      [rule(RBAC, 'clusterroles', 'escalate,update')],
      [`C2 ${CD}`, 'R10 high', 'R11 high'],
    ],
    [
      'C3 certificates',
      [
        rule(CERTS, 'certificatesigningrequests', 'create'),
        rule(CERTS, 'certificatesigningrequests/approval', 'update'),
        rule(CERTS, 'signers', 'approve'),
      ],
      [`C3 ${CD}`, 'R12 high', 'R25 high', 'R21 medium'],
    ],
  ],
};

for (const [group, list] of Object.entries(cases)) {
  describe(group, () => {
    it.each(list)('%s', (_, rules, expected) => {
      expect(found(rules).sort()).toEqual([...expected].sort());
    });
  });
}

describe('wildcards report every row they could authorize', () => {
  it('get on every core resource', () => {
    const ids = found([core('*', 'get')]);
    expect(ids).toEqual(
      expect.arrayContaining([`R02 ${CD}`, `R04 ${CS}`, 'R15 high', 'R20 medium', 'R22 low'])
    );
  });

  it('everything in one group is not full control', () => {
    const ids = found([rule('apps', '*', '*')]);
    expect(ids).toEqual(expect.arrayContaining(['R06 high', 'R15 high', 'R17 medium']));
    expect(ids.join()).not.toMatch(/R01|R04|R16/);
  });

  it('named full control is rated by the other rows', () => {
    const ids = found([rule('*', '*', '*', 'x')]);
    expect(ids).toEqual(expect.arrayContaining([`R02 ${CD}`, `R04 ${CS}`, 'R07 medium']));
    expect(ids.join()).not.toMatch(/R01/);
  });
});

describe('scope', () => {
  it('S2 drops cluster-scoped resources and URLs in a namespace', () => {
    const rules = [core('nodes,persistentvolumes', 'delete'), url('/logs/*', 'get')];
    expect(found(rules, 'namespace')).toEqual([]);
  });

  it('S2 keeps the own Namespace object', () => {
    expect(found([core('namespaces', 'delete')], 'namespace')).toEqual([`R16 ${CD}`]);
    expect(found([core('namespaces', 'create')], 'namespace')).toEqual([]);
  });

  it('S2 keeps bind on clusterroles', () => {
    const rules = [rule(RBAC, 'clusterroles', 'bind'), rule(RBAC, 'rolebindings', 'create')];
    expect(found(rules, 'namespace')).toContain(`C1 ${CD}`);
  });

  it('S3 rates a Role by what it grants in a namespace', () => {
    const rules = [core('nodes', 'delete')];
    expect(analyzeRole({ kind: 'Role', rules })).toEqual([]);
    expect(analyzeRole({ kind: 'ClusterRole', rules })).toHaveLength(1);
  });

  it('S5 keeps custom resources', () => {
    expect(found([rule('foo.io', 'widgets', 'get')], 'namespace')).toEqual(['R22 low']);
  });
});

describe('E2 each finding carries what triggered it', () => {
  it('lists only the PolicyRules that match, with their permissions', () => {
    const secrets = core('secrets', 'get');
    const [finding] = analyzeRules([secrets, core('serviceaccounts', 'impersonate')], 'cluster');
    expect(finding).toMatchObject({
      id: 'R04',
      rules: [secrets],
      permissions: { secrets: ['get'] },
      namedOnly: false,
    });
  });

  it('marks a lowered finding as limited to named objects', () => {
    expect(analyzeRules([core('pods', 'delete,patch', 'one')], 'cluster')[0]).toMatchObject({
      id: 'R06',
      level: 'medium',
      namedOnly: true,
    });
  });

  it('tolerates rules with fields missing', () => {
    expect(analyzeRole({ kind: 'Role' })).toEqual([]);
    expect(analyzeRules([{}, { verbs: ['get'] }], 'cluster')).toEqual([]);
  });
});

describe('bindings', () => {
  const reader = { kind: 'ClusterRole', rules: [core('pods', 'get')] };
  const writer = { kind: 'ClusterRole', rules: [core('pods', 'delete')] };
  const assess = (subject: Subject, role?: RoleLike, kind = 'ClusterRoleBinding') => {
    const binding = { kind, roleRef: { kind: 'ClusterRole', name: 'r' }, subjects: [subject] };
    const result = assessBinding(binding, role);
    return {
      subjects: result.subjectFindings.map(f => `${f.id} ${f.level}`),
      level: result.rating.level,
      complete: result.rating.complete,
    };
  };
  const group = (name: string) => ({ kind: 'Group', name });

  it.each([
    ['B01', group('system:unauthenticated')],
    ['B01', { kind: 'User', name: 'system:anonymous' }],
    ['B02', group('system:authenticated')],
    ['B03', group('system:serviceaccounts')],
    ['B03', group('system:serviceaccounts:demo')],
  ])('%s is high only when the role is significant: %o', (id, subject) => {
    expect(assess(subject, reader).subjects).toEqual([`${id} low`]);
    expect(assess(subject, writer).subjects).toEqual([`${id} high`]);
  });

  it('B04 system:masters is critical whatever the role', () => {
    expect(assess(group('system:masters'), reader).subjects).toEqual([`B04 ${CD}`]);
  });

  it('B06 a "*" in a name is only a likely mistake', () => {
    expect(assess({ kind: 'User', name: '*' }, writer).subjects).toEqual(['B06 low']);
  });

  it('B07 a missing role leaves the rating incomplete', () => {
    expect(assess(group('system:authenticated'))).toEqual({
      subjects: ['B02 low'],
      level: 'low',
      complete: false,
    });
    expect(assess({ kind: 'User', name: 'ann' })).toEqual({
      subjects: [],
      level: 'safe',
      complete: false,
    });
  });

  it('has no finding for the name of a role or for being cluster-wide', () => {
    const binding = {
      kind: 'ClusterRoleBinding',
      roleRef: { kind: 'ClusterRole', name: 'cluster-admin' },
      subjects: [{ kind: 'User', name: 'ann' }],
    };
    expect(assessBinding(binding, { kind: 'ClusterRole', rules: [] }).rating.findings).toEqual([]);
  });

  it('S2 rates a ClusterRole by what a RoleBinding can grant of it', () => {
    const nodes = { kind: 'ClusterRole', rules: [core('nodes', 'delete')] };
    expect(assess({ kind: 'User', name: 'ann' }, nodes, 'RoleBinding').level).toBe('safe');
  });
});
