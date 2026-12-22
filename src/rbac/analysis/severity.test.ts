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

// Tests for L5 (see docs/parity/FEATURES.md), matching FE types/security.types.ts.

import { describe, expect, it } from 'vitest';
import type { SecurityIssue, SecurityLevel } from '../types';
import {
  getIssuePriority,
  isCriticalIssue,
  isHighRiskIssue,
  sortIssuesBySeverity,
} from './severity';

const issue = (severity: SecurityLevel, title: string = severity): SecurityIssue => ({
  severity,
  title,
  description: '',
  details: { type: 'cluster-scope', affectedRules: 0, namespaceCount: 'all' },
});

describe('severity model', () => {
  it('ranks levels from critical-destructive (6) down to safe (1)', () => {
    const levels: SecurityLevel[] = [
      'critical-destructive',
      'critical-sensitive',
      'high',
      'medium',
      'low',
      'safe',
    ];
    expect(levels.map(l => getIssuePriority(issue(l)))).toEqual([6, 5, 4, 3, 2, 1]);
  });

  it('treats both critical levels as critical, and nothing else', () => {
    expect(isCriticalIssue(issue('critical-destructive'))).toBe(true);
    expect(isCriticalIssue(issue('critical-sensitive'))).toBe(true);
    expect(isCriticalIssue(issue('high'))).toBe(false);
  });

  it('treats high and the critical levels as high risk', () => {
    expect(isHighRiskIssue(issue('critical-sensitive'))).toBe(true);
    expect(isHighRiskIssue(issue('high'))).toBe(true);
    expect(isHighRiskIssue(issue('medium'))).toBe(false);
    expect(isHighRiskIssue(issue('low'))).toBe(false);
  });

  it('sorts highest severity first without mutating the input', () => {
    const input = [issue('low', 'a'), issue('critical-destructive', 'b'), issue('high', 'c')];
    const snapshot = [...input];
    expect(sortIssuesBySeverity(input).map(i => i.title)).toEqual(['b', 'c', 'a']);
    expect(input).toEqual(snapshot);
  });

  it('keeps the original order for equal severity (stable sort)', () => {
    const input = [issue('high', 'first'), issue('high', 'second'), issue('high', 'third')];
    expect(sortIssuesBySeverity(input).map(i => i.title)).toEqual(['first', 'second', 'third']);
  });
});
