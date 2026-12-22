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
const AGG = 'apiregistration.k8s.io';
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
    ['R06 named stays', [core('pods', 'patch', 'one')], ['R06 high']],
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
    ['R27 redirect an API group', [rule(AGG, 'apiservices', 'patch', 'v1.x')], ['R27 high']],
    [
      'R28 actions on any resource',
      [core('pods', 'impersonate-on:user-info:list')],
      ['R28 medium'],
    ],
    [
      'R09 binding cluster-admin by name stays',
      [rule(RBAC, 'clusterroles', 'bind', 'cluster-admin')],
      ['R09 high'],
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
      'C1 patch counts on ClusterRoleBindings',
      [rule(RBAC, 'clusterroles', 'bind'), rule(RBAC, 'clusterrolebindings', 'patch')],
      [`C1 ${CD}`, 'R09 high', 'R11 high'],
    ],
    [
      'C1 not when bind cannot reach cluster-admin',
      [rule(RBAC, 'clusterroles', 'bind', 'view'), rule(RBAC, 'rolebindings', 'create')],
      ['R11 high', 'R09 medium'],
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
    expect(analyzeRules([core('pods/exec', 'create', 'one')], 'cluster')[0]).toMatchObject({
      id: 'R07',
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

describe('second review', () => {
  const ids = (rules: PolicyRule[], scope: Scope = 'cluster') =>
    analyzeRules(rules, scope).map(f => `${f.id} ${f.level}`);
  const has = (rules: PolicyRule[], id: string, scope: Scope = 'cluster') =>
    analyzeRules(rules, scope).some(f => f.id === id);
  const bind = (...names: string[]) => rule(RBAC, 'clusterroles', 'bind', ...names);
  const bindings = (verbs: string, resource = 'clusterrolebindings', ...names: string[]) =>
    rule(RBAC, resource, verbs, ...names);

  it('M3 has no "<resource>/*", and userextras needs a subresource', () => {
    expect(ids([core('pods/*', 'get,create,delete')])).toEqual([]);
    expect(ids([rule('authentication.k8s.io', 'userextras', 'impersonate')])).not.toContain(
      'R08 high'
    );
  });

  it('M4 applies names when the group is "*"', () => {
    expect(ids([rule('*', 'pods', 'create', 'x')])).toEqual([]);
    expect(ids([rule('*', 'secrets', 'deletecollection', 'x')])).toEqual([]);
  });

  it('R04 deletecollection returns the Secrets', () => {
    expect(has([core('secrets', 'deletecollection')], 'R04')).toBe(true);
  });

  it('S2 reports no wildcard on what a RoleBinding cannot grant', () => {
    expect(ids([core('nodes', '*')], 'namespace')).toEqual([]);
    expect(ids([rule(RBAC, 'clusterrolebindings', '*')], 'namespace')).toEqual([]);
    expect(has([rule(RBAC, 'clusterroles', '*')], 'R15', 'namespace')).toBe(true);
  });

  it('S2 keeps the subresources of the own Namespace', () => {
    expect(ids([core('namespaces/finalize', 'update')], 'namespace')).toEqual(['R21 medium']);
  });

  it.each([
    ['authentication.k8s.io', 'users,groups,nodes', 'impersonate:user-info'],
    ['', 'componentstatuses', 'delete'],
    ['networking.k8s.io', 'ipaddresses,servicecidrs', 'delete'],
    ['certificates.k8s.io', 'clustertrustbundles', 'delete'],
  ])('S5 knows %s %s as cluster-scoped', (group, resources, verbs) => {
    expect(ids([rule(group, resources, verbs)], 'namespace')).toEqual([]);
  });

  it('R24 does not take /debugger for /debug', () => {
    expect(ids([url('/debugger', 'get')])).toEqual(['R24 low']);
    expect(ids([url('/debug', 'get')])).toEqual(['R24 medium']);
  });

  it('C1 needs a way to choose the role', () => {
    expect(has([bind(), bindings('update', 'rolebindings')], 'C1')).toBe(false);
    expect(has([bind(), bindings('patch')], 'C1')).toBe(true);
    // D7: any named ClusterRoleBinding may be one that grants cluster-admin.
    expect(has([bind(), bindings('patch', 'clusterrolebindings', 'other')], 'C1')).toBe(true);
    expect(has([rule(RBAC, 'roles', 'bind'), bindings('create', 'rolebindings')], 'C1')).toBe(
      false
    );
  });

  it('C1 stays critical when bind names cluster-admin', () => {
    expect(ids([bind('cluster-admin'), bindings('create')])).toContain(`C1 ${CD}`);
    expect(has([bind('view'), bindings('create')], 'C1')).toBe(false);
  });

  it('C2 needs names that overlap', () => {
    const roles = (verbs: string, ...names: string[]) =>
      rule(RBAC, 'clusterroles', verbs, ...names);
    expect(has([roles('escalate', 'a'), roles('patch', 'b')], 'C2')).toBe(false);
    expect(has([roles('escalate', 'a'), roles('patch', 'a', 'b')], 'C2')).toBe(true);
  });

  it('C3 needs the client signer', () => {
    const csr = [
      rule(CERTS, 'certificatesigningrequests', 'create'),
      rule(CERTS, 'certificatesigningrequests/approval', 'update'),
    ];
    const signer = (...names: string[]) => rule(CERTS, 'signers', 'approve', ...names);
    expect(has([...csr, signer('example.com/serving')], 'C3')).toBe(false);
    expect(has([...csr, signer('kubernetes.io/*')], 'C3')).toBe(true);
    expect(has([...csr, signer()], 'C3')).toBe(true);
  });
});

describe('third review', () => {
  const ids = (rules: PolicyRule[], scope: Scope = 'cluster') =>
    analyzeRules(rules, scope).map(f => `${f.id} ${f.level}`);
  const AUTHN = 'authentication.k8s.io';

  it('R06 editing a Job cannot change what it runs', () => {
    expect(ids([rule('batch', 'jobs', 'create')])).toEqual(['R06 high']);
    expect(ids([rule('batch', 'jobs', 'update,patch', 'one')])).toEqual(['R21 medium']);
    expect(ids([rule('batch', 'cronjobs', 'patch')])).toEqual(['R06 high']);
  });

  it.each([
    ['users', 'impersonate:*'],
    ['users', 'impersonate:serviceaccount'],
    ['serviceaccounts', 'impersonate:user-info'],
    ['users', 'impersonate:made-up'],
    ['users', 'impersonate-on:*'],
    ['users', 'impersonate-on:user-info:*'],
    ['users', 'impersonate-on:made-up:get'],
  ])('R26/R28 %s "%s" grants nothing', (resource, verb) => {
    expect(ids([rule(AUTHN, resource, verb)])).toEqual([]);
  });

  it.each([
    ['uids', 'impersonate:user-info'],
    ['userextras/scopes', 'impersonate:user-info'],
    ['serviceaccounts', 'impersonate:serviceaccount'],
    ['nodes', 'impersonate:associated-node'],
  ])('R26 %s "%s"', (resource, verb) => {
    expect(ids([rule(AUTHN, resource, verb)])).toEqual(['R26 high']);
  });

  it('R28 follows the scope of the action it allows', () => {
    const get = [core('namespaces', 'impersonate-on:user-info:get')];
    expect(ids(get, 'namespace')).toEqual(['R28 medium']);
    const nodes = [core('nodes', 'impersonate-on:user-info:get')];
    expect(ids(nodes, 'namespace')).toEqual([]);
  });
});

describe('a "*" verb includes the special verbs', () => {
  it.each([
    ['', 'users', 'R03'],
    ['', 'serviceaccounts', 'R08'],
    [RBAC, 'clusterroles', 'R09'],
    [RBAC, 'clusterroles', 'R10'],
    [CERTS, 'signers', 'R25'],
    ['authentication.k8s.io', 'users', 'R26'],
    ['authentication.k8s.io', 'nodes', 'R26'],
  ])('M1 "%s" %s reports %s', (group, resource, id) => {
    expect(analyzeRules([rule(group, resource, '*')], 'cluster').map(f => f.id)).toContain(id);
  });
});

describe('R02 needs a verb that a proxied request can have', () => {
  it.each(['get', 'create', 'delete', '*'])('reports %s', verb => {
    expect(analyzeRules([core('nodes/proxy', verb)], 'cluster').map(f => f.id)).toContain('R02');
  });

  it.each(['impersonate:arbitrary-node', 'bind', 'deletecollection'])('not %s', verb => {
    const rules = [rule('*', '*', verb)];
    expect(analyzeRules(rules, 'cluster').map(f => f.id)).not.toContain('R02');
  });
});

describe('R03 and S2, as the API server behaves', () => {
  const impersonate = (resource: string) =>
    analyzeRules(
      [{ ...core(resource, 'impersonate'), resourceNames: ['system:masters'] }],
      'cluster'
    ).find(f => f.id === 'R03')!.level;

  it('R03 treats only the group system:masters as special', () => {
    expect(impersonate('groups')).toBe('critical-destructive');
    expect(impersonate('users')).toBe('high');
  });

  it('S2 lets a RoleBinding watch its own Namespace', () => {
    expect(analyzeRules([core('namespaces', 'watch')], 'namespace').map(f => f.id)).toEqual([
      'R22',
    ]);
    expect(analyzeRules([core('namespaces', 'list')], 'namespace')).toEqual([]);
  });
});
