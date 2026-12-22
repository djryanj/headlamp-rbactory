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

/** The Kubernetes object someone's access is being asked about. */
export interface ResourceRef {
  kind: string;
  name: string;
  namespace?: string;
}

/** What one principal may do to a resource. Ported from FE services/api.ts. */
export interface AccessGrant {
  principal: Subject;
  scope: string;
  verbs: string[];
}

/** Unified risk level, highest first. Ported from FE types/security.types.ts. */
export type SecurityLevel =
  | 'critical-destructive' // Immediate, irreversible damage (delete, *, ...)
  | 'critical-sensitive' // Access to sensitive data (secrets, configmaps, ...)
  | 'high' // Privilege escalation, impersonation
  | 'medium' // Resource modification without escalation
  | 'low' // Read-only access
  | 'safe'; // Minimal risk

/** A rule ID from docs/security-analysis-rules.md. */
export type RuleId =
  | 'R01'
  | 'R02'
  | 'R03'
  | 'R04'
  | 'R05'
  | 'R06'
  | 'R07'
  | 'R08'
  | 'R09'
  | 'R10'
  | 'R11'
  | 'R12'
  | 'R13'
  | 'R14'
  | 'R15'
  | 'R16'
  | 'R17'
  | 'R18'
  | 'R19'
  | 'R20'
  | 'R21'
  | 'R22'
  | 'R23'
  | 'R24'
  | 'R25'
  | 'R26'
  | 'R27'
  | 'R28'
  | 'C1'
  | 'C2'
  | 'C3'
  | 'B01'
  | 'B02'
  | 'B03'
  | 'B04'
  | 'B06';

export interface Finding {
  id: RuleId;
  level: SecurityLevel;
  /** The level is lower than usual because every rule behind it names its objects. */
  namedOnly: boolean;
  /** What triggered it, in the PolicyRules' own terms: resource or URL to verbs. */
  permissions: Record<string, string[]>;
  /** The PolicyRules that triggered it. */
  rules: PolicyRule[];
  /** For findings about the subjects of a binding. */
  subjects?: string[];
}

export interface Rating {
  /** Highest level among the findings, or 'safe' when there are none. */
  level: SecurityLevel;
  /** Highest level first. */
  findings: Finding[];
  /** False when something could not be read, so the level may be too low. */
  complete: boolean;
}
