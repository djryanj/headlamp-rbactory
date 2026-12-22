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

import {
  bindingName,
  gaps,
  levelName,
  oneLine,
  policyRule,
  question,
  roleName,
  scopeName,
} from './common';
import type { Report } from './report';
import type { ReportText } from './text';

/** X7: a leading =, +, - or @ makes a spreadsheet run the cell. */
const cell = (value: string) => {
  const line = oneLine(value);
  const safe = /^[=+\-@\t]/.test(line) ? `'${line}` : line;
  return `"${safe.replace(/"/g, '""')}"`;
};

const COLUMNS = [
  'record',
  'cluster',
  'kind',
  'subjectNamespace',
  'name',
  'rules',
  'level',
  'resource',
  'verbs',
  'binding',
  'role',
  'scope',
  'names',
  'policyRules',
  'complete',
  'note',
] as const;
type Record_ = Partial<Record<(typeof COLUMNS)[number], string>>;

/**
 * One table, so that a spreadsheet can filter it: "warning", "question" and "limit" records, then
 * one "access" record for each grant behind an answer.
 */
export function toCsv(report: Report, text: ReportText): string {
  const records: Record_[] = [];
  if (!report.complete) records.push({ record: 'warning', note: text.incomplete });
  for (const note of gaps(report, text)) records.push({ record: 'warning', note });
  records.push({ record: 'question', note: text.title[report.kind] });
  for (const [label, value] of question(report, text)) {
    records.push({ record: 'question', note: `${label}: ${value}` });
  }
  for (const note of text.limits) records.push({ record: 'limit', note });
  for (const row of report.parts.flatMap(p => p.rows)) {
    for (const grant of row.grants.length ? row.grants : [undefined]) {
      records.push({
        record: 'access',
        cluster: row.cluster,
        kind: row.kind,
        subjectNamespace: row.namespace,
        name: row.name,
        rules: row.ids.join(' '),
        level: levelName(row, text),
        resource: row.resource,
        verbs: (grant?.verbs ?? row.verbs).join(' '),
        binding: grant ? bindingName(grant.binding) : text.groupItself,
        role: grant && roleName(grant),
        scope: scopeName(grant, text),
        names: grant?.names?.join(' '),
        policyRules: grant?.rules.map(r => policyRule(r, text)).join(' | '),
        complete: row.complete ? text.yes : text.no,
      });
    }
  }
  const header = COLUMNS.map(c => cell(text.labels[c]));
  const body = records.map(r => COLUMNS.map(c => cell(r[c] ?? '')));
  return [header, ...body].map(cells => `${cells.join(',')}\r\n`).join('');
}
