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

// The words of a report. The views fill them in translated; src/rbac has no translator.

import type { RuleId, SecurityLevel } from '../types';

export interface ReportText {
  title: { access: string; sensitive: string };
  incomplete: string;
  /** X5. */
  limits: string[];
  headings: {
    question: string;
    gaps: string;
    limits: string;
    summary: string;
    answers: string;
    evidence: string;
  };
  labels: {
    resource: string;
    group: string;
    verb: string;
    namespace: string;
    name: string;
    clusters: string;
    generated: string;
    version: string;
    cluster: string;
    subject: string;
    kind: string;
    subjectNamespace: string;
    verbs: string;
    level: string;
    rules: string;
    grantedBy: string;
    binding: string;
    role: string;
    scope: string;
    names: string;
    policyRules: string;
    complete: string;
    record: string;
    note: string;
  };
  yes: string;
  no: string;
  any: string;
  core: string;
  nobody: string;
  groupItself: string;
  clusterWide: string;
  inNamespace: (namespace: string) => string;
  unresolved: (binding: string) => string;
  onlyFor: (names: string) => string;
  levels: Record<SecurityLevel, string>;
  atLeast: (level: SecurityLevel) => string;
  rules: Record<RuleId, [title: string, reason: string]>;
}
