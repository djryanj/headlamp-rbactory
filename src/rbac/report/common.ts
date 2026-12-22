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

// Parts that the Markdown and CSV writers share.

import type { PrincipalBinding } from '../graph/principals';
import type { AccessGrant } from '../graph/whoCan';
import type { PolicyRule } from '../types';
import type { Report, ReportRow } from './report';
import type { ReportText } from './text';

/** A value from the cluster on one line, so that it cannot start a new row or paragraph. */
export const oneLine = (value: string) => value.replace(/[\r\n]+/g, ' ');

export const bindingName = (b: PrincipalBinding) =>
  `${b.namespace ? `${b.namespace}/` : ''}${b.name}`;

export const roleName = ({ role }: AccessGrant) =>
  role ? `${role.kind} ${role.namespace ? `${role.namespace}/` : ''}${role.name}` : '';

export const scopeName = (grant: AccessGrant | undefined, text: ReportText) =>
  grant?.namespace ? text.inNamespace(grant.namespace) : text.clusterWide;

export const levelName = (row: ReportRow, text: ReportText) =>
  row.complete ? text.levels[row.level] : text.atLeast(row.level);

/** A PolicyRule in its own field names. */
export function policyRule(rule: PolicyRule, text: ReportText): string {
  const groups = (rule.apiGroups ?? []).map(g => g || text.core);
  return [
    ['apiGroups', groups],
    ['resources', rule.resources ?? []],
    ['verbs', rule.verbs ?? []],
    ['resourceNames', rule.resourceNames ?? []],
  ]
    .filter(([, values]) => values.length)
    .map(([field, values]) => `${field}: ${(values as string[]).join(', ')}`)
    .join('; ');
}

/** X2: the question and where it was asked, as label and value. */
export function question(report: Report, text: ReportText): [string, string][] {
  const { labels, any, core } = text;
  const { query } = report;
  const asked: [string, string][] =
    report.kind === 'access'
      ? [
          [labels.resource, query.resource ?? ''],
          [labels.group, query.group || core],
          [labels.verb, query.verb ?? any],
          [labels.namespace, query.namespace ?? any],
          [labels.name, query.name ?? any],
        ]
      : [[labels.namespace, query.namespace ?? any]];
  return [
    ...asked,
    [labels.clusters, report.clusters.join(', ')],
    [labels.generated, report.generated],
    [labels.version, report.version],
  ];
}

/** X3. */
export const gaps = (report: Report, text: ReportText) => [
  ...report.gaps,
  ...report.unresolved.map(b =>
    text.unresolved(`${bindingName(b)} (${b.roleRef?.kind} ${b.roleRef?.name})`)
  ),
];
