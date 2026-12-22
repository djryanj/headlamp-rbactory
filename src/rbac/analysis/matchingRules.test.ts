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
import type { PolicyRule, RoleLike } from '../types';
import { analyzeRoleSecurity, matchingRules } from './roleAnalysis';

const secrets: PolicyRule = { resources: ['secrets'], verbs: ['get'] };
const pods: PolicyRule = { resources: ['pods'], verbs: ['delete'] };
const bindings: PolicyRule = { resources: ['rolebindings'], verbs: ['*'] };

describe('matchingRules', () => {
  it('returns the rules behind a finding', () => {
    const role = { kind: 'ClusterRole', rules: [secrets, pods, bindings] };
    expect(matchingRules('sensitive-resources', role)).toEqual([secrets]);
    expect(matchingRules('destructive-verbs', role)).toEqual([pods, bindings]);
    expect(matchingRules('rbac-modification', role)).toEqual([bindings]);
    expect(matchingRules('cluster-scope', role)).toEqual([secrets, pods]);
  });

  it('returns as many rules as each finding says were affected', () => {
    const roles: RoleLike[] = [
      { kind: 'ClusterRole', rules: [secrets, pods, bindings] },
      { kind: 'ClusterRole', rules: [{ apiGroups: ['*'], resources: ['*'], verbs: ['*'] }, pods] },
      { kind: 'Role', rules: [{ resources: ['*'], verbs: ['get'] }, { verbs: ['*'] }] },
    ];
    for (const role of roles) {
      for (const { details } of analyzeRoleSecurity(role)) {
        if ('affectedRules' in details) {
          expect([details.type, matchingRules(details.type, role).length]).toEqual([
            details.type,
            details.affectedRules,
          ]);
        }
      }
    }
  });

  it('has none for findings that are not about rules', () => {
    expect(matchingRules('cluster-binding', { rules: [secrets] })).toEqual([]);
  });
});
