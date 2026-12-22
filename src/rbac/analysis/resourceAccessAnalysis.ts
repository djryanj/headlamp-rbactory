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

// Port of FE securityAnalysis.ts `analyzeResourceAccessSecurity` (parity row L4).

import type { AccessGrant, ResourceRef, SecurityIssue } from '../types';

const SENSITIVE_KINDS = [
  'Secret',
  'ConfigMap',
  'ServiceAccount',
  'PersistentVolume',
  'PersistentVolumeClaim',
];
const PUBLIC_GROUPS = ['system:authenticated', 'system:unauthenticated'];
const READ_VERBS = ['get', 'list', 'watch', '*'];
const WRITE_VERBS = ['create', 'update', 'patch', '*'];
const DELETE_VERBS = ['delete', 'deletecollection', '*'];
/** More writers than this is flagged as excessive. */
const WRITERS_THRESHOLD = 5;

const principalKey = ({ principal: p }: AccessGrant) => `${p.kind}:${p.name}:${p.namespace || ''}`;
const formatPrincipal = ({ principal: p }: AccessGrant) =>
  p.namespace ? `${p.kind}:${p.name} (${p.namespace})` : `${p.kind}:${p.name}`;
const countPrincipals = (grants: readonly AccessGrant[]) => new Set(grants.map(principalKey)).size;
const principalList = (grants: readonly AccessGrant[]) =>
  [...new Set(grants.map(formatPrincipal))].sort();

/** Security implications of who has access to one resource. */
export function analyzeResourceAccessSecurity(
  resource: ResourceRef,
  grants: readonly AccessGrant[]
): SecurityIssue[] {
  const issues: SecurityIssue[] = [];
  if (grants.length === 0) return issues;

  const { kind: resourceType, name: resourceName } = resource;
  const withAny = (verbs: string[]) => grants.filter(g => g.verbs.some(v => verbs.includes(v)));
  const hasRead = withAny(READ_VERBS).length > 0;
  const hasWrite = withAny(WRITE_VERBS).length > 0;
  const hasDelete = withAny(DELETE_VERBS).length > 0;

  const publicGrants = grants.filter(
    g => g.principal.kind === 'Group' && PUBLIC_GROUPS.includes(g.principal.name)
  );
  if (publicGrants.length > 0) {
    // Not de-duplicated, as in the original.
    const groupNames = publicGrants.map(g => g.principal.name);
    const audience = groupNames.includes('system:unauthenticated')
      ? 'unauthenticated users'
      : 'all authenticated users';
    issues.push({
      severity: 'critical-destructive',
      title: 'Public Resource Access',
      description: `This ${resourceType} is accessible to ${audience}, a critical security risk.`,
      details: {
        type: 'public-resource-access',
        resourceType,
        resourceName,
        groupNames,
        principals: principalList(publicGrants),
      },
    });
  }

  if (SENSITIVE_KINDS.includes(resourceType) && (hasRead || hasWrite)) {
    const exposed = withAny(hasWrite ? WRITE_VERBS : READ_VERBS);
    const principalCount = countPrincipals(exposed);
    issues.push({
      severity: 'critical-sensitive',
      title: 'Sensitive Resource Exposure',
      description: `This ${resourceType} contains sensitive data and has ${
        hasWrite ? 'write' : 'read'
      } access granted to ${principalCount} principal(s).`,
      details: {
        type: 'sensitive-resource-exposure',
        resourceType,
        resourceName,
        principalCount,
        hasReadAccess: hasRead,
        hasWriteAccess: hasWrite,
        principals: principalList(exposed),
      },
    });
  }

  if (hasDelete) {
    const deleters = withAny(DELETE_VERBS);
    const principalCount = countPrincipals(deleters);
    issues.push({
      severity: 'critical-destructive',
      title: 'Unrestricted Delete Access',
      description: `${principalCount} principal(s) can delete this ${resourceType}, which could cause service disruption or data loss.`,
      details: {
        type: 'unrestricted-delete-access',
        resourceType,
        resourceName,
        principalCount,
        principals: principalList(deleters),
      },
    });
  }

  const wildcards = withAny(['*']);
  if (wildcards.length > 0) {
    const principalCount = countPrincipals(wildcards);
    issues.push({
      severity: 'high',
      title: 'Wildcard Verb Access',
      description: `${principalCount} principal(s) have wildcard (*) verb permissions on this ${resourceType}, granting unrestricted actions.`,
      details: {
        type: 'wildcard-resource-access',
        principalCount,
        wildcardVerbs: ['*'],
        principals: principalList(wildcards),
      },
    });
  }

  if (hasWrite) {
    const writers = withAny([...WRITE_VERBS, ...DELETE_VERBS]);
    const principalCount = countPrincipals(writers);
    if (principalCount > WRITERS_THRESHOLD) {
      issues.push({
        severity: 'high',
        title: 'Excessive Write Access',
        description: `${principalCount} principals have write access to this ${resourceType}. Consider reducing the number of principals with modification rights.`,
        details: {
          type: 'excessive-access',
          principalCount,
          resourceType,
          hasWriteAccess: true,
          hasDeleteAccess: hasDelete,
          principals: principalList(writers),
        },
      });
    }
  }

  const clusterGrants = grants.filter(g => g.scope === 'cluster');
  const clusterCount = countPrincipals(clusterGrants);
  const namespacedCount = countPrincipals(grants.filter(g => g.scope !== 'cluster'));
  if (clusterCount > namespacedCount) {
    issues.push({
      severity: 'medium',
      title: 'Cluster-Wide Access Dominance',
      description: `More principals have cluster-wide access (${clusterCount}) than namespace-scoped access (${namespacedCount}) to this ${resourceType}.`,
      details: {
        type: 'cluster-wide-resource-access',
        principalCount: clusterCount,
        resourceType,
        resourceName,
        principals: principalList(clusterGrants),
      },
    });
  }

  return issues;
}
