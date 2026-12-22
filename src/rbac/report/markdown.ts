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

import type { PolicyRule } from '../types';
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
import type { Report, ReportRow } from './report';
import type { ReportText } from './text';

/** X7: nothing from the cluster becomes formatting, HTML or a new line. */
const escape = (value: string) => oneLine(value).replace(/[\\`*_[\]<>|#]/g, '\\$&');

const table = (headers: string[], rows: string[][]) => [
  `| ${headers.join(' | ')} |`,
  `|${headers.map(() => '---').join('|')}|`,
  ...rows.map(cells => `| ${cells.join(' | ')} |`),
];

const subject = (row: ReportRow) =>
  escape(`${row.kind} ${row.namespace ? `${row.namespace}/` : ''}${row.name}`);

/** Whether the file needs to say which cluster a row is from. */
const several = (report: Report) => report.clusters.length > 1;

function answers(report: Report, rows: ReportRow[], text: ReportText): string[] {
  const { labels } = text;
  if (!rows.length) return [text.nobody];
  const cluster = several(report);
  return table(
    [
      ...(cluster ? [labels.cluster] : []),
      labels.subject,
      labels.resource,
      labels.verbs,
      labels.level,
      labels.rules,
      labels.grantedBy,
      labels.scope,
    ],
    rows.map(row => [
      ...(cluster ? [escape(row.cluster ?? '')] : []),
      subject(row),
      escape(row.resource),
      escape(row.verbs.join(', ')),
      levelName(row, text),
      row.ids.join(', '),
      row.grants
        .map(g => {
          const names = g.names ? ` (${text.onlyFor(g.names.join(', '))})` : '';
          return escape(`${bindingName(g.binding)} → ${roleName(g)}${names}`);
        })
        .join('<br>') || text.groupItself,
      [...new Set(row.grants.map(g => scopeName(g, text)))].map(escape).join('<br>') ||
        text.clusterWide,
    ])
  );
}

/** One line for each subject of a sensitive-access report, worst first. */
function summary(report: Report, text: ReportText): string[] {
  const { labels } = text;
  const found = new Map<string, { row: ReportRow; ids: Set<string> }>();
  for (const part of report.parts) {
    for (const row of part.rows) {
      const key = `${row.cluster} ${subject(row)}`;
      const entry = found.get(key) ?? { row, ids: new Set<string>() };
      found.set(key, entry);
      entry.ids.add(part.id!);
    }
  }
  if (!found.size) return [text.nobody];
  const cluster = several(report);
  return table(
    [...(cluster ? [labels.cluster] : []), labels.subject, labels.rules],
    [...found.values()]
      .sort((a, b) => b.ids.size - a.ids.size || subject(a.row).localeCompare(subject(b.row)))
      .map(({ row, ids }) => [
        ...(cluster ? [escape(row.cluster ?? '')] : []),
        subject(row),
        [...ids].join(', '),
      ])
  );
}

/** The PolicyRules behind the answers, once for each role (X4). */
function evidence(report: Report, text: ReportText): string[] {
  const roles = new Map<string, Set<PolicyRule>>();
  for (const grant of report.parts.flatMap(p => p.rows).flatMap(r => r.grants)) {
    const name = `${several(report) ? `${grant.role?.cluster} ` : ''}${roleName(grant)}`;
    const rules = roles.get(name) ?? new Set();
    roles.set(name, rules);
    grant.rules.forEach(r => rules.add(r));
  }
  return [...roles]
    .sort(([a], [b]) => a.localeCompare(b))
    .flatMap(([name, rules]) => [
      `### ${escape(name)}`,
      '',
      ...[...rules].map(r => `- ${escape(policyRule(r, text))}`),
      '',
    ]);
}

export function toMarkdown(report: Report, text: ReportText): string {
  const { headings } = text;
  const missing = gaps(report, text);
  const lines = [`# ${text.title[report.kind]}`, ''];
  if (!report.complete) lines.push(`> **${text.incomplete}**`, '');
  lines.push(...question(report, text).map(([label, value]) => `- ${label}: ${escape(value)}`), '');
  if (missing.length) {
    lines.push(`## ${headings.gaps}`, '', ...missing.map(g => `- ${escape(g)}`), '');
  }
  lines.push(`## ${headings.limits}`, '', ...text.limits.map(l => `- ${l}`), '');
  if (report.kind === 'sensitive') {
    lines.push(`## ${headings.summary}`, '', ...summary(report, text), '');
  }
  for (const { id, rows } of report.parts) {
    lines.push(`## ${id ? `${id} · ${text.rules[id][0]}` : headings.answers}`, '');
    if (id) lines.push(text.rules[id][1], '');
    lines.push(...answers(report, rows, text), '');
  }
  lines.push(`## ${headings.evidence}`, '', ...evidence(report, text));
  return `${lines.join('\n').trimEnd()}\n`;
}
