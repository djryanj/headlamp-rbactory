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

// Section 12 of docs/security-analysis-rules.md: what goes into a report.

import { highestLevel } from '../analysis/analyze';
import { ROWS } from '../analysis/catalogue';
import { getLevelPriority } from '../analysis/severity';
import type { PrincipalBinding } from '../graph/principals';
import type { RoleIndex } from '../graph/roleRef';
import { AccessEntry, AccessGrant, AccessQuery, whoCan } from '../graph/whoCan';
import type { RuleId, SecurityLevel, Subject } from '../types';

/** The roles and bindings a report is made from, and what is missing from them. */
export interface ReportSource {
  index: RoleIndex;
  bindings: PrincipalBinding[];
  clusters: string[];
  isListed: (cluster?: string) => boolean;
  /** X3: what could not be read, in words. */
  gaps: string[];
}

export interface Stamp {
  generated: string;
  version: string;
}

export interface ReportRow extends Subject {
  cluster?: string;
  /** As kubectl writes it, such as "deployments.apps". */
  resource: string;
  verbs: string[];
  level: SecurityLevel;
  ids: RuleId[];
  complete: boolean;
  grants: AccessGrant[];
}

export interface ReportPart {
  /** The rule of section 5, in a sensitive-access report. */
  id?: RuleId;
  rows: ReportRow[];
}

export interface Report extends Stamp {
  kind: 'access' | 'sensitive';
  query: Partial<AccessQuery>;
  clusters: string[];
  gaps: string[];
  /** W7. */
  unresolved: PrincipalBinding[];
  complete: boolean;
  parts: ReportPart[];
}

const written = (group: string, resource: string) => (group ? `${resource}.${group}` : resource);

const rowOf = (
  { kind, name, namespace, cluster, verbs, rating, grants }: AccessEntry,
  resource: string
): ReportRow => ({
  kind,
  name,
  namespace,
  cluster,
  resource,
  verbs,
  level: rating.level,
  ids: rating.findings.map(f => f.id),
  complete: rating.complete,
  grants,
});

function assemble(
  kind: Report['kind'],
  { clusters, gaps }: ReportSource,
  query: Partial<AccessQuery>,
  stamp: Stamp,
  parts: ReportPart[],
  unresolved: Iterable<PrincipalBinding>
): Report {
  const missing = [...new Set(unresolved)];
  return {
    ...stamp,
    kind,
    query,
    clusters,
    gaps,
    unresolved: missing,
    complete: !gaps.length && !missing.length,
    parts,
  };
}

export function accessReport(source: ReportSource, query: AccessQuery, stamp: Stamp): Report {
  const { entries, unresolved } = whoCan(source.bindings, source.index, query, source);
  const resource = written(query.group, query.resource);
  const rows = entries.map(e => rowOf(e, resource));
  return assemble('access', source, query, stamp, [{ rows }], unresolved);
}

/** X6: the rows of section 5 rated high or higher, by rule. */
const sensitiveRows = () => {
  const parts = new Map<RuleId, typeof ROWS>();
  for (const row of ROWS) {
    if (getLevelPriority(row.level) < getLevelPriority('high') || row.id === 'R15') continue;
    parts.set(row.id, [...(parts.get(row.id) ?? []), row]);
  }
  return [...parts].sort(([a], [b]) => a.localeCompare(b));
};

export function sensitiveReport(
  source: ReportSource,
  { namespace }: { namespace?: string },
  stamp: Stamp
): Report {
  const unresolved: PrincipalBinding[] = [];
  const parts = sensitiveRows().map(([id, rows]): ReportPart => {
    const found: ReportRow[] = [];
    for (const { group, resources, verbs } of rows.flatMap(row => row.permissions)) {
      for (const resource of resources) {
        const answer = whoCan(
          source.bindings,
          source.index,
          { group, resource, verbs, namespace },
          source
        );
        unresolved.push(...answer.unresolved);
        for (const entry of answer.entries) {
          // The superuser group needs no rule to have any of this.
          const masters = entry.ownFindings.some(f => f.id === 'B04');
          const grants = entry.grants.filter(g => g.findings.some(f => f.id === id));
          if (!masters && !grants.length) continue;
          const findings = masters
            ? entry.ownFindings
            : grants.flatMap(g => g.findings.filter(f => f.id === id));
          found.push({
            ...rowOf(entry, written(group, resource)),
            verbs: masters ? verbs : [...new Set(grants.flatMap(g => g.verbs))],
            level: highestLevel(findings),
            ids: [id],
            grants,
          });
        }
      }
    }
    return { id, rows: found };
  });
  return assemble('sensitive', source, { namespace }, stamp, parts, unresolved);
}
