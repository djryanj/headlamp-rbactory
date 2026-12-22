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
import { analyzePrincipalSecurity } from './principalAnalysis';

const user = { kind: 'User', name: 'ann' };
const secrets = { kind: 'Role', rules: [{ resources: ['secrets'], verbs: ['get'] }] };
const moreSecrets = {
  kind: 'Role',
  rules: [
    { resources: ['secrets'], verbs: ['list'] },
    { resources: ['configmaps'], verbs: ['list'] },
  ],
};

describe('analyzePrincipalSecurity', () => {
  it('finds nothing for a user without roles', () => {
    expect(analyzePrincipalSecurity(user, [])).toEqual([]);
  });

  it('reports each kind of role issue once, taken from the first role that has it', () => {
    const issues = analyzePrincipalSecurity(user, [secrets, moreSecrets]);
    expect(issues).toHaveLength(1);
    expect(issues[0].description).toMatch(/ \(inherited from bound roles\)$/);
    expect(issues[0].details).toMatchObject({ type: 'sensitive-resources', affectedRules: 1 });
  });

  it('adds a low notice for a service account', () => {
    const sa = { kind: 'ServiceAccount', name: 'ci', namespace: 'demo' };
    expect(analyzePrincipalSecurity(sa, [])).toEqual([
      {
        severity: 'low',
        title: 'Service Account',
        description:
          'This is a service account. Ensure it follows the principle of least privilege.',
        details: { type: 'service-account', name: 'ci', namespace: 'demo' },
      },
    ]);
  });

  it('omits the namespace of a service account that has none', () => {
    const [issue] = analyzePrincipalSecurity({ kind: 'ServiceAccount', name: 'ci' }, []);
    expect(issue.details).toEqual({ type: 'service-account', name: 'ci' });
  });
});

describe('analyzePrincipalSecurity with differing severities', () => {
  it('keeps the most severe finding of each type, whatever the role order', () => {
    const rule = { resources: ['configmaps'], verbs: ['get'] };
    const limited = { kind: 'Role', rules: [{ ...rule, resourceNames: ['one'] }] };
    const open = { kind: 'Role', rules: [rule] };
    for (const roles of [
      [limited, open],
      [open, limited],
    ]) {
      const issues = analyzePrincipalSecurity({ kind: 'User', name: 'ann' }, roles);
      expect(issues.map(i => i.severity)).toEqual(['critical-sensitive']);
    }
  });
});
