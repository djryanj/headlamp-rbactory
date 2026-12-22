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
import { summarizeBindingRisk } from './bindingRisk';

const viewer = { kind: 'ClusterRole', rules: [{ resources: ['pods'], verbs: ['get'] }] };
const roleRef = { kind: 'ClusterRole', name: 'viewer' };
const subjects = [{ kind: 'User', name: 'ann' }];

describe('summarizeBindingRisk', () => {
  it('takes the highest severity across the binding and its role, sorted', () => {
    const risk = summarizeBindingRisk({ kind: 'ClusterRoleBinding', roleRef, subjects }, viewer);
    expect(risk.level).toBe('medium');
    expect(risk.issues.map(i => i.details.type)).toEqual(['cluster-binding', 'cluster-scope']);
  });

  it('does not call a RoleBinding to a ClusterRole cluster-wide', () => {
    const risk = summarizeBindingRisk({ kind: 'RoleBinding', roleRef, subjects }, viewer);
    expect(risk).toEqual({ level: 'safe', issues: [] });
  });
});
