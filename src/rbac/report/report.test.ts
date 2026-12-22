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

// Section 12 of docs/security-analysis-rules.md.

import { describe, expect, it } from 'vitest';
import type { PrincipalBinding } from '../graph/principals';
import { IndexedRole, indexRoles } from '../graph/roleRef';
import type { PolicyRule, Subject } from '../types';
import { toCsv } from './csv';
import { toMarkdown } from './markdown';
import { accessReport, sensitiveReport } from './report';
import { testText } from './testdata/text';

const rule = (resources: string, verbs: string, extra: PolicyRule = {}): PolicyRule => ({
  apiGroups: [''],
  resources: resources.split(' '),
  verbs: verbs.split(' '),
  ...extra,
});
const role = (name: string, rules: PolicyRule[]): IndexedRole => ({
  kind: 'ClusterRole',
  cluster: 'c',
  name,
  rules,
});
const bind = (roleName: string, subject: string | Subject): PrincipalBinding => ({
  kind: 'ClusterRoleBinding',
  cluster: 'c',
  name: `${roleName}-binding`,
  roleRef: { kind: 'ClusterRole', name: roleName },
  subjects: [typeof subject === 'string' ? { kind: 'User', name: subject } : subject],
});
const source = (roles: IndexedRole[], bindings: PrincipalBinding[], gaps: string[] = []) => ({
  index: indexRoles(roles),
  bindings,
  clusters: ['c'],
  isListed: () => !gaps.length,
  gaps,
});
const stamp = { generated: '2026-12-22T10:00:00.000Z', version: '0.1.0' };

const reader = role('reader', [rule('secrets', 'get list')]);
const one = source([reader], [bind('reader', 'ann')]);
const question = { group: '', resource: 'secrets' };

describe('X1 to X4: an access report', () => {
  const report = accessReport(one, question, stamp);
  const ann = report.parts[0].rows.find(r => r.name === 'ann')!;

  it('states the question, clusters and time', () => {
    expect(report.query).toEqual(question);
    expect(report.clusters).toEqual(['c']);
    expect(report.generated).toBe(stamp.generated);
  });

  it('shows each answer with its grants and PolicyRules', () => {
    expect(ann).toMatchObject({
      resource: 'secrets',
      verbs: ['get', 'list'],
      level: 'critical-sensitive',
      ids: ['R04'],
      complete: true,
    });
    expect(ann.grants[0]).toMatchObject({ rules: [reader.rules![0]] });
    expect(ann.grants[0].binding.name).toBe('reader-binding');
    expect(ann.grants[0].role!.name).toBe('reader');
  });

  it('X3 carries what could not be read, and marks itself incomplete', () => {
    const gone = bind('gone', 'bob');
    const partial = accessReport(
      source([reader], [bind('reader', 'ann'), gone], ['Could not list Roles']),
      question,
      stamp
    );
    expect(partial.gaps).toEqual(['Could not list Roles']);
    expect(partial.unresolved).toEqual([gone]);
    expect(partial.complete).toBe(false);
    expect(report.complete).toBe(true);
  });
});

describe('X6: the sensitive-access report', () => {
  const roles = [
    role('mixed', [rule('secrets', 'get delete'), rule('pods/exec', 'create')]),
    role('harmless', [rule('pods configmaps', 'get list delete')]),
    role('god', [rule('*', '*', { apiGroups: ['*'] })]),
  ];
  const report = sensitiveReport(
    source(
      roles,
      roles.map(r => bind(r.name, r.name))
    ),
    {},
    stamp
  );
  const inPart = (id: string) =>
    report.parts
      .find(p => p.id === id)!
      .rows.filter(r => r.name !== 'system:masters')
      .map(r => `${r.name} ${r.resource} ${r.verbs.join(',')}`);

  it('has one part for each rule rated high or higher', () => {
    expect(report.parts.map(p => p.id)).toEqual(
      'R02 R03 R04 R05 R06 R07 R08 R09 R10 R11 R12 R13 R14 R16 R25 R26 R27'.split(' ')
    );
  });

  it('puts a subject in a part only for that rule, with its verbs', () => {
    expect(inPart('R04')).toContain('mixed secrets get');
    expect(inPart('R16')).toContain('mixed secrets delete');
    expect(inPart('R07')).toContain('mixed pods/exec create');
    expect(report.parts.flatMap(p => p.rows).filter(r => r.name === 'harmless')).toEqual([]);
  });

  it('shows a wildcard rule through the permissions it gives', () => {
    expect(inPart('R02')).toEqual(['god nodes/proxy get,list,watch,create,update,patch,delete']);
    expect(inPart('R06')).toContain('god deployments.apps create,update,patch');
    expect(inPart('R06')).toContain('god jobs.batch create');
  });
});

describe('X2, X4, X5 and X7: the files', () => {
  const hostile = '=HYPERLINK("x")|*b*<i>\nnext';
  const bad = source([reader], [bind('reader', hostile)], ['Could not list Roles']);
  const report = accessReport(bad, question, stamp);
  const markdown = toMarkdown(report, testText);
  const csv = toCsv(report, testText);

  it('starts with the warning, the question and the limits', () => {
    expect(markdown.indexOf('may be incomplete')).toBeLessThan(markdown.indexOf('## '));
    for (const text of ['Could not list Roles', stamp.generated, '0.1.0', 'not who has']) {
      expect(markdown).toContain(text);
      expect(csv).toContain(text);
    }
  });

  it('shows the evidence', () => {
    const plain = toMarkdown(accessReport(one, question, stamp), testText);
    for (const text of ['ann', 'R04', 'reader-binding', 'ClusterRole reader', 'get, list']) {
      expect(plain).toContain(text);
    }
    expect(plain).toContain('resources: secrets; verbs: get, list');
    expect(plain).not.toContain('may be incomplete');
  });

  it('X7 keeps a name from becoming Markdown or a new line', () => {
    expect(markdown).toContain('=HYPERLINK("x")\\|\\*b\\*\\<i\\> next');
  });

  it('X7 keeps a CSV cell from running as a formula', () => {
    expect(csv).toContain(`"'=HYPERLINK(""x"")|*b*<i> next"`);
  });

  it('writes one CSV row for each grant, after the warnings', () => {
    const lines = toCsv(accessReport(one, question, stamp), testText).trim().split('\r\n');
    expect(lines.filter(l => l.startsWith('"access"'))).toHaveLength(2);
    expect(lines.filter(l => l.startsWith('"warning"'))).toHaveLength(0);
  });
});

describe('X6: the user extras shorthand', () => {
  const authn = (resource: string) =>
    rule(resource, 'impersonate', { apiGroups: ['authentication.k8s.io'] });

  it.each(['userextras/scopes', '*/scale', '*'])('finds impersonation through %s', resource => {
    const roles = [role('r', [authn(resource)])];
    const report = sensitiveReport(source(roles, [bind('r', 'ann')]), {}, stamp);
    const rows = report.parts.find(p => p.id === 'R08')!.rows;
    expect(rows.map(r => `${r.name} ${r.resource}`)).toContain(
      'ann userextras/*.authentication.k8s.io'
    );
  });
});
