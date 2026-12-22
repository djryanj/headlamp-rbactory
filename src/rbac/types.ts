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

// Framework-independent RBAC types. No React and no Headlamp imports in src/rbac/.

/** A rule of a Role or ClusterRole. Every field is optional: real objects omit empty ones. */
export interface PolicyRule {
  apiGroups?: string[];
  resources?: string[];
  resourceNames?: string[];
  nonResourceURLs?: string[];
  verbs?: string[];
}

/** The part of a Role or ClusterRole the analysis needs. Kube objects satisfy it structurally. */
export interface RoleLike {
  kind?: string;
  rules?: PolicyRule[];
}

export interface Subject {
  kind: string;
  name: string;
  namespace?: string;
}

/** The part of a RoleBinding or ClusterRoleBinding the analysis needs. */
export interface BindingLike {
  kind?: string;
  roleRef?: { kind?: string; name?: string };
  subjects?: Subject[];
}

/** Unified risk level, highest first. Ported from FE types/security.types.ts. */
export type SecurityLevel =
  | 'critical-destructive' // Immediate, irreversible damage (delete, *, ...)
  | 'critical-sensitive' // Access to sensitive data (secrets, configmaps, ...)
  | 'high' // Privilege escalation, impersonation
  | 'medium' // Resource modification without escalation
  | 'low' // Read-only access
  | 'safe'; // Minimal risk

export type ResourceVerbMap = Record<string, string[]>;

/** Per-issue payload. Extended as more analyses are ported (bindings, principals, access). */
export type IssueDetails =
  | {
      type: 'wildcard-all';
      apiGroups: string[];
      resourceVerbMap: ResourceVerbMap;
      affectedRules: number;
    }
  | { type: 'wildcard-verbs'; resourceVerbMap: ResourceVerbMap; affectedRules: number }
  | { type: 'wildcard-resources'; resourceVerbMap: ResourceVerbMap; affectedRules: number }
  | { type: 'sensitive-resources'; resourceVerbMap: ResourceVerbMap; affectedRules: number }
  | { type: 'destructive-verbs'; resourceVerbMap: ResourceVerbMap; affectedRules: number }
  | { type: 'rbac-modification'; resourceVerbMap: ResourceVerbMap; affectedRules: number }
  | { type: 'cluster-scope'; affectedRules: number; namespaceCount: 'all' | number }
  | { type: 'cluster-admin-binding'; roleName: string; subjectCount: number; subjects: string[] }
  | { type: 'cluster-binding'; subjectCount: number; subjects: string[]; roleName?: string }
  | { type: 'wildcard-subject'; subjects: string[]; roleName?: string }
  | { type: 'authenticated-group'; groupName: string; subjects: string[]; roleName?: string }
  | { type: 'unauthenticated-group'; groupName: string; subjects: string[]; roleName?: string };

export interface SecurityIssue {
  severity: SecurityLevel;
  title: string;
  description: string;
  details: IssueDetails;
}

export interface Risk {
  /** Highest severity among the issues, or 'safe' when there are none. */
  level: SecurityLevel;
  /** Highest severity first. */
  issues: SecurityIssue[];
}
