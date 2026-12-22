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

// Port of FE securityAnalysis.ts `analyzePrincipalSecurity` (parity row L3).

import type { RoleLike, SecurityIssue, Subject } from '../types';
import { analyzeRoleSecurity } from './roleAnalysis';
import { getIssuePriority } from './severity';

/**
 * Issues of the roles bound to a principal, one per type: the most severe, else the first. `analyze` lets a caller that looks at
 * many principals cache the analysis of each role.
 */
export function analyzePrincipalSecurity(
  principal: Subject,
  roles: readonly RoleLike[],
  analyze: (role: RoleLike) => SecurityIssue[] = analyzeRoleSecurity
): SecurityIssue[] {
  const byType = new Map<string, SecurityIssue>();
  for (const issue of roles.flatMap(analyze)) {
    const kept = byType.get(issue.details.type);
    if (!kept || getIssuePriority(issue) > getIssuePriority(kept)) {
      byType.set(issue.details.type, issue);
    }
  }
  const issues = [...byType.values()].map(issue => ({
    ...issue,
    description: `${issue.description} (inherited from bound roles)`,
  }));

  if (principal.kind === 'ServiceAccount') {
    issues.push({
      severity: 'low',
      title: 'Service Account',
      description: 'This is a service account. Ensure it follows the principle of least privilege.',
      details: {
        type: 'service-account',
        name: principal.name,
        ...(principal.namespace ? { namespace: principal.namespace } : {}),
      },
    });
  }
  return issues;
}
