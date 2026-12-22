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

// Characterization tests for L1 (see docs/parity/FEATURES.md).
// The original, FE components/RBACVisualizer/utils/securityAnalysis.ts `analyzeRoleSecurity`,
// has no tests, so these pin what it does. Quirks are called out where a test pins one.

import { describe, expect, it } from 'vitest';
import type { PolicyRule, RoleLike } from '../types';
import { analyzeRoleSecurity } from './roleAnalysis';

const rule = (r: Partial<PolicyRule>): PolicyRule => ({ ...r });
const role = (rules: PolicyRule[], kind = 'Role'): RoleLike => ({ kind, rules });
const titles = (r: RoleLike) => analyzeRoleSecurity(r).map(i => i.title);
const find = (r: RoleLike, type: string) =>
  analyzeRoleSecurity(r).find(i => i.details.type === type);

describe('analyzeRoleSecurity', () => {
  describe('empty and malformed input', () => {
    it('returns no issues when the role has no rules', () => {
      expect(analyzeRoleSecurity({ kind: 'Role' })).toEqual([]);
      expect(analyzeRoleSecurity(role([]))).toEqual([]);
    });

    it('does not throw on rules with missing fields', () => {
      expect(() =>
        analyzeRoleSecurity(role([{}, { verbs: ['get'] }, { resources: ['pods'] }]))
      ).not.toThrow();
    });

    it('returns nothing for a benign read-only rule on a namespaced Role', () => {
      const r = role([rule({ apiGroups: [''], resources: ['pods'], verbs: ['get', 'list'] })]);
      expect(analyzeRoleSecurity(r)).toEqual([]);
    });
  });

  describe('wildcard-all (cluster-admin equivalent)', () => {
    it('flags */*/* as critical-destructive', () => {
      const r = role([rule({ apiGroups: ['*'], resources: ['*'], verbs: ['*'] })]);
      const issue = find(r, 'wildcard-all');
      expect(issue).toMatchObject({
        severity: 'critical-destructive',
        title: 'Cluster Admin Equivalent',
        details: {
          type: 'wildcard-all',
          apiGroups: ['*'],
          resourceVerbMap: { '*': ['*'] },
          affectedRules: 1,
        },
      });
    });

    it('quirk: an apiGroups of [""] (core group) also counts as wildcard-all', () => {
      const r = role([rule({ apiGroups: [''], resources: ['*'], verbs: ['*'] })]);
      expect(find(r, 'wildcard-all')?.details).toMatchObject({ apiGroups: [''] });
    });

    it('requires apiGroups to include "*" or ""; a named group alone does not qualify', () => {
      const r = role([rule({ apiGroups: ['apps'], resources: ['*'], verbs: ['*'] })]);
      expect(find(r, 'wildcard-all')).toBeUndefined();
    });

    it('collects and de-duplicates apiGroups, and counts every matching rule', () => {
      const r = role([
        rule({ apiGroups: ['*'], resources: ['*'], verbs: ['*'] }),
        rule({ apiGroups: ['', '*'], resources: ['*'], verbs: ['*'] }),
      ]);
      expect(find(r, 'wildcard-all')?.details).toMatchObject({
        apiGroups: ['*', ''],
        affectedRules: 2,
      });
    });

    it('suppresses the separate wildcard-verbs and wildcard-resources issues', () => {
      const r = role([rule({ apiGroups: ['*'], resources: ['*'], verbs: ['*'] })]);
      expect(find(r, 'wildcard-verbs')).toBeUndefined();
      expect(find(r, 'wildcard-resources')).toBeUndefined();
    });
  });

  describe('wildcard verbs', () => {
    it('flags "*" verbs as high, mapping each affected resource to ["*"]', () => {
      const r = role([
        rule({ apiGroups: ['apps'], resources: ['deployments', 'statefulsets'], verbs: ['*'] }),
      ]);
      expect(find(r, 'wildcard-verbs')).toMatchObject({
        severity: 'high',
        title: 'Wildcard Verbs',
        details: {
          type: 'wildcard-verbs',
          resourceVerbMap: { deployments: ['*'], statefulsets: ['*'] },
          affectedRules: 1,
        },
      });
    });

    it('de-duplicates resources across rules but counts each rule', () => {
      const r = role([
        rule({ apiGroups: ['apps'], resources: ['deployments'], verbs: ['*'] }),
        rule({ apiGroups: ['apps'], resources: ['deployments', 'replicasets'], verbs: ['*'] }),
      ]);
      expect(find(r, 'wildcard-verbs')?.details).toMatchObject({
        resourceVerbMap: { deployments: ['*'], replicasets: ['*'] },
        affectedRules: 2,
      });
    });
  });

  describe('wildcard resources', () => {
    it('flags "*" resources as high, mapping "*" to the de-duplicated verbs', () => {
      const r = role([
        rule({ apiGroups: ['apps'], resources: ['*'], verbs: ['get', 'list'] }),
        rule({ apiGroups: ['batch'], resources: ['*'], verbs: ['list', 'watch'] }),
      ]);
      expect(find(r, 'wildcard-resources')).toMatchObject({
        severity: 'high',
        title: 'Wildcard Resources',
        details: {
          type: 'wildcard-resources',
          resourceVerbMap: { '*': ['get', 'list', 'watch'] },
          affectedRules: 2,
        },
      });
    });
  });

  describe('sensitive resources', () => {
    it.each(['secrets', 'configmaps', 'serviceaccounts'])('flags read access to %s', resource => {
      const r = role([rule({ apiGroups: [''], resources: [resource], verbs: ['get'] })]);
      expect(find(r, 'sensitive-resources')).toMatchObject({
        severity: 'critical-sensitive',
        title: 'Sensitive Resource Access',
        details: {
          type: 'sensitive-resources',
          resourceVerbMap: { [resource]: ['get'] },
          affectedRules: 1,
        },
      });
    });

    it('only maps the sensitive resources of a mixed rule, and merges verbs across rules', () => {
      const r = role([
        rule({ apiGroups: [''], resources: ['pods', 'secrets'], verbs: ['get'] }),
        rule({ apiGroups: [''], resources: ['secrets'], verbs: ['get', 'update'] }),
      ]);
      expect(find(r, 'sensitive-resources')?.details).toMatchObject({
        resourceVerbMap: { secrets: ['get', 'update'] },
        affectedRules: 2,
      });
    });

    it.each(['get', 'list', 'watch', 'create', 'update', 'patch', 'delete'])(
      'counts %s as dangerous on secrets',
      verb => {
        const r = role([rule({ resources: ['secrets'], verbs: [verb] })]);
        expect(find(r, 'sensitive-resources')).toBeDefined();
      }
    );

    it('does not flag secrets when no verb is in the dangerous list (e.g. only deletecollection)', () => {
      const r = role([rule({ resources: ['secrets'], verbs: ['deletecollection'] })]);
      expect(find(r, 'sensitive-resources')).toBeUndefined();
    });

    it('does not flag secrets with empty verbs', () => {
      const r = role([rule({ resources: ['secrets'], verbs: [] })]);
      expect(find(r, 'sensitive-resources')).toBeUndefined();
    });
  });

  describe('destructive verbs', () => {
    it.each(['delete', 'deletecollection'])('flags %s as critical-destructive', verb => {
      const r = role([rule({ apiGroups: [''], resources: ['pods'], verbs: [verb] })]);
      expect(find(r, 'destructive-verbs')).toMatchObject({
        severity: 'critical-destructive',
        title: 'Destructive Permissions',
        details: { type: 'destructive-verbs', resourceVerbMap: { pods: [verb] }, affectedRules: 1 },
      });
    });

    it('maps every resource of the rule, but only its destructive verbs', () => {
      const r = role([rule({ resources: ['pods', 'services'], verbs: ['get', 'delete'] })]);
      expect(find(r, 'destructive-verbs')?.details).toMatchObject({
        resourceVerbMap: { pods: ['delete'], services: ['delete'] },
      });
    });

    it('merges and de-duplicates verbs across rules', () => {
      const r = role([
        rule({ resources: ['pods'], verbs: ['delete'] }),
        rule({ resources: ['pods'], verbs: ['delete', 'deletecollection'] }),
      ]);
      expect(find(r, 'destructive-verbs')?.details).toMatchObject({
        resourceVerbMap: { pods: ['delete', 'deletecollection'] },
        affectedRules: 2,
      });
    });
  });

  describe('RBAC modification (privilege escalation)', () => {
    it.each(['create', 'update', 'patch', 'delete', 'bind', 'escalate'])(
      'flags %s on rolebindings as high',
      verb => {
        const r = role([
          rule({
            apiGroups: ['rbac.authorization.k8s.io'],
            resources: ['rolebindings'],
            verbs: [verb],
          }),
        ]);
        expect(find(r, 'rbac-modification')).toMatchObject({
          severity: 'high',
          title: 'Privilege Escalation Risk',
          details: {
            type: 'rbac-modification',
            resourceVerbMap: { rolebindings: [verb] },
            affectedRules: 1,
          },
        });
      }
    );

    it.each(['roles', 'clusterroles', 'rolebindings', 'clusterrolebindings'])(
      'covers %s',
      resource => {
        const r = role([rule({ resources: [resource], verbs: ['create'] })]);
        expect(find(r, 'rbac-modification')).toBeDefined();
      }
    );

    it('does not flag read-only access to RBAC resources', () => {
      const r = role([
        rule({ resources: ['roles', 'clusterrolebindings'], verbs: ['get', 'list', 'watch'] }),
      ]);
      expect(find(r, 'rbac-modification')).toBeUndefined();
    });

    it('quirk: "impersonate" is not in the modify list, so it is not flagged here', () => {
      const r = role([rule({ resources: ['roles'], verbs: ['impersonate'] })]);
      expect(find(r, 'rbac-modification')).toBeUndefined();
    });

    it('only maps the RBAC resources of a mixed rule', () => {
      const r = role([rule({ resources: ['pods', 'roles'], verbs: ['create'] })]);
      expect(find(r, 'rbac-modification')?.details).toMatchObject({
        resourceVerbMap: { roles: ['create'] },
      });
    });
  });

  describe('cluster scope', () => {
    it('flags a ClusterRole with a non-RBAC rule as low, counting those rules', () => {
      const r = role(
        [
          rule({ resources: ['pods'], verbs: ['get'] }),
          rule({ resources: ['services'], verbs: ['get'] }),
          rule({ resources: ['roles'], verbs: ['get'] }),
        ],
        'ClusterRole'
      );
      expect(find(r, 'cluster-scope')).toMatchObject({
        severity: 'low',
        title: 'Cluster-Wide Scope',
        details: { type: 'cluster-scope', affectedRules: 2, namespaceCount: 'all' },
      });
    });

    it('does not flag a namespaced Role', () => {
      expect(
        find(role([rule({ resources: ['pods'], verbs: ['get'] })]), 'cluster-scope')
      ).toBeUndefined();
    });

    it('does not flag a ClusterRole that only touches RBAC resources', () => {
      const r = role(
        [rule({ resources: ['roles', 'clusterroles'], verbs: ['get'] })],
        'ClusterRole'
      );
      expect(find(r, 'cluster-scope')).toBeUndefined();
    });

    it('ignores rules that name no resources (e.g. nonResourceURLs only)', () => {
      const r = role([rule({ nonResourceURLs: ['/healthz'], verbs: ['get'] })], 'ClusterRole');
      expect(find(r, 'cluster-scope')).toBeUndefined();
    });

    it('also applies to a cluster-admin ClusterRole, which therefore gets two issues', () => {
      const r = role([rule({ apiGroups: ['*'], resources: ['*'], verbs: ['*'] })], 'ClusterRole');
      expect(titles(r)).toEqual(['Cluster Admin Equivalent', 'Cluster-Wide Scope']);
    });
  });

  describe('ordering', () => {
    it('emits issues in the original check order, not sorted by severity', () => {
      const r = role(
        [
          rule({ apiGroups: ['apps'], resources: ['deployments'], verbs: ['*'] }),
          rule({ apiGroups: [''], resources: ['secrets'], verbs: ['get', 'delete'] }),
          rule({ apiGroups: ['rbac.authorization.k8s.io'], resources: ['roles'], verbs: ['bind'] }),
        ],
        'ClusterRole'
      );
      expect(titles(r)).toEqual([
        'Wildcard Verbs',
        'Sensitive Resource Access',
        'Destructive Permissions',
        'Privilege Escalation Risk',
        'Cluster-Wide Scope',
      ]);
    });
  });

  it('does not mutate its input', () => {
    const r = role(
      [rule({ resources: ['secrets', 'pods'], verbs: ['get', 'delete'] })],
      'ClusterRole'
    );
    const before = JSON.stringify(r);
    analyzeRoleSecurity(r);
    expect(JSON.stringify(r)).toBe(before);
  });
});

// Deviation from the original, which ignored "*" in these three checks.
describe('a wildcard verb counts as every verb', () => {
  const issueTypes = (resources: string[], apiGroups = ['']) =>
    analyzeRoleSecurity({ kind: 'Role', rules: [{ apiGroups, resources, verbs: ['*'] }] }).map(
      i => i.details.type
    );

  it('for sensitive resources and destruction', () => {
    expect(issueTypes(['secrets'])).toEqual([
      'wildcard-verbs',
      'sensitive-resources',
      'destructive-verbs',
    ]);
  });

  it('for RBAC modification', () => {
    expect(issueTypes(['rolebindings'])).toContain('rbac-modification');
  });

  it('shows the wildcard as the destructive verb', () => {
    const [issue] = analyzeRoleSecurity({
      rules: [{ resources: ['deployments'], verbs: ['*'] }],
    }).filter(i => i.details.type === 'destructive-verbs');
    expect(issue.details).toMatchObject({ resourceVerbMap: { deployments: ['*'] } });
  });

  it('does not repeat a cluster-admin rule as destructive', () => {
    expect(issueTypes(['*'], ['*'])).toEqual(['wildcard-all']);
  });
});

const findingOf = (type: string, ...rules: object[]) =>
  analyzeRoleSecurity({ kind: 'Role', rules }).find(i => i.details.type === type);

// Deviation from the original, which only looked for the sensitive resources by name.
describe('a wildcard resource includes the sensitive ones', () => {
  it('when the rule covers the core API group', () => {
    for (const apiGroups of [[''], ['*']]) {
      expect(
        findingOf('sensitive-resources', { apiGroups, resources: ['*'], verbs: ['get'] })
      ).toMatchObject({
        severity: 'critical-sensitive',
        details: { resourceVerbMap: { '*': ['get'] } },
      });
    }
  });

  it('but not within another API group', () => {
    const rule = { apiGroups: ['apps'], resources: ['*'], verbs: ['get'] };
    expect(findingOf('sensitive-resources', rule)).toBeUndefined();
  });

  it('without repeating a cluster-admin rule', () => {
    const rule = { apiGroups: ['*'], resources: ['*'], verbs: ['*'] };
    expect(findingOf('sensitive-resources', rule)).toBeUndefined();
  });
});

// Deviation from the original, which ignored resourceNames.
describe('access limited to named objects', () => {
  const named = (resource: string, verbs: string[]) => ({
    apiGroups: [''],
    resources: [resource],
    resourceNames: ['one'],
    verbs,
  });

  it.each(['sensitive-resources', 'destructive-verbs'])('rates %s as medium', type => {
    const issue = findingOf(type, named('configmaps', ['get', 'delete']));
    expect(issue).toMatchObject({ severity: 'medium', details: { namedOnly: true } });
  });

  it('stays critical for secrets', () => {
    const rule = named('secrets', ['get', 'delete']);
    expect(findingOf('sensitive-resources', rule)?.severity).toBe('critical-sensitive');
    expect(findingOf('destructive-verbs', rule)?.severity).toBe('critical-destructive');
    expect(findingOf('sensitive-resources', rule)?.details).not.toHaveProperty('namedOnly');
  });

  it('stays critical for every resource, which includes secrets', () => {
    expect(findingOf('sensitive-resources', named('*', ['get']))?.severity).toBe(
      'critical-sensitive'
    );
  });

  it('stays critical when another rule grants the same without names', () => {
    const open = { resources: ['configmaps'], verbs: ['get'] };
    expect(findingOf('sensitive-resources', named('configmaps', ['get']), open)?.severity).toBe(
      'critical-sensitive'
    );
  });
});
