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
import { summarizeRoleRisk } from './roleRisk';
import { getLevelPriority } from './severity';

describe('summarizeRoleRisk', () => {
  it('reports safe with no issues for a role without rules', () => {
    expect(summarizeRoleRisk({ kind: 'Role' })).toEqual({ level: 'safe', issues: [] });
  });

  it('takes the highest severity, with issues sorted highest first', () => {
    const summary = summarizeRoleRisk({
      kind: 'ClusterRole',
      rules: [{ apiGroups: [''], resources: ['secrets'], verbs: ['get', 'delete'] }],
    });
    expect(summary.level).toBe('critical-destructive');
    expect(summary.issues.map(i => i.severity)).toEqual([
      'critical-destructive',
      'critical-sensitive',
      'low',
    ]);
  });
});

describe('getLevelPriority', () => {
  it('orders the levels from safe to critical-destructive', () => {
    const levels = [
      'safe',
      'low',
      'medium',
      'high',
      'critical-sensitive',
      'critical-destructive',
    ] as const;
    const priorities = levels.map(getLevelPriority);
    expect(priorities).toEqual([...priorities].sort((a, b) => a - b));
    expect(new Set(priorities).size).toBe(levels.length);
  });
});
