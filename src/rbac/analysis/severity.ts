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

import type { SecurityIssue, SecurityLevel } from '../types';

const PRIORITY: Record<SecurityLevel, number> = {
  'critical-destructive': 6,
  'critical-sensitive': 5,
  high: 4,
  medium: 3,
  low: 2,
  safe: 1,
};

/** Numeric priority for sorting; higher is more severe. */
export function getLevelPriority(level: SecurityLevel): number {
  return PRIORITY[level] ?? 0;
}

/** As getLevelPriority, for an issue. */
export function getIssuePriority(issue: Pick<SecurityIssue, 'severity'>): number {
  return getLevelPriority(issue.severity);
}

export function isCriticalIssue(issue: Pick<SecurityIssue, 'severity'>): boolean {
  return issue.severity === 'critical-destructive' || issue.severity === 'critical-sensitive';
}

/** High risk or above. */
export function isHighRiskIssue(issue: Pick<SecurityIssue, 'severity'>): boolean {
  return isCriticalIssue(issue) || issue.severity === 'high';
}

/** Highest severity first. Returns a new array; equal severities keep their order. */
export function sortIssuesBySeverity(issues: readonly SecurityIssue[]): SecurityIssue[] {
  return [...issues].sort((a, b) => getIssuePriority(b) - getIssuePriority(a));
}
