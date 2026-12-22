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

// Evaluates PolicyRules against the rules of docs/security-analysis-rules.md (sections 2 to 6).

import type {
  BindingLike,
  Finding,
  PolicyRule,
  Rating,
  RoleLike,
  RuleId,
  SecurityLevel,
  Subject,
} from '../types';
import {
  effectiveInNamespace,
  grantsNothing,
  groupMatches,
  impersonatedVerb,
  IMPERSONATION,
  isNamed,
  namesExclude,
  Permission,
  resourceMatches,
  ROWS,
  verbMatches,
} from './catalogue';
import { getLevelPriority } from './severity';

/** Where the rules apply: through a ClusterRoleBinding or through a RoleBinding (S1, S2). */
export type Scope = 'cluster' | 'namespace';

const RBAC = 'rbac.authorization.k8s.io';
const CERTS = 'certificates.k8s.io';
const READ_VERBS = ['get', 'list', 'watch'];
const DELETE_VERBS = ['delete', 'deletecollection'];
/** Verbs that mean something only where a row names them. */
const SPECIAL_VERBS = [
  'bind',
  'escalate',
  'approve',
  'impersonate',
  'impersonate:user-info',
  'impersonate:serviceaccount',
  'impersonate:arbitrary-node',
  'impersonate:associated-node',
];
/** What a '*' verb stands for; 'other' is any verb not listed here. */
const ALL_VERBS = [
  ...READ_VERBS,
  'create',
  'update',
  'patch',
  ...DELETE_VERBS,
  'other',
  ...SPECIAL_VERBS,
];

const unique = <T>(items: readonly T[]) => [...new Set(items)];

/** One reason for a finding; findings are built by merging these by ID. */
interface Hit {
  id: RuleId;
  level: SecurityLevel;
  lowered: boolean;
  key: string;
  verb: string;
  rule: PolicyRule;
}

function toFindings(hits: Hit[]): Finding[] {
  const byId = new Map<RuleId, Hit[]>();
  for (const hit of hits) {
    const group = byId.get(hit.id);
    if (group) group.push(hit);
    else byId.set(hit.id, [hit]);
  }
  return sortFindings(
    [...byId].map(([id, group]) => {
      const permissions: Record<string, string[]> = {};
      for (const { key, verb } of group) {
        permissions[key] = unique([...(permissions[key] ?? []), verb]);
      }
      return {
        id,
        level: highestLevel(group),
        namedOnly: group.every(h => h.lowered),
        permissions,
        rules: unique(group.map(h => h.rule)),
      };
    })
  );
}

export function highestLevel(items: readonly { level: SecurityLevel }[]): SecurityLevel {
  return items.reduce<SecurityLevel>(
    (top, { level }) => (getLevelPriority(level) > getLevelPriority(top) ? level : top),
    'safe'
  );
}

/** Highest level first, then by ID. Returns a new array. */
export function sortFindings(findings: readonly Finding[]): Finding[] {
  return [...findings].sort(
    (a, b) => getLevelPriority(b.level) - getLevelPriority(a.level) || a.id.localeCompare(b.id)
  );
}

const isFullControl = (r: PolicyRule) =>
  !isNamed(r) &&
  !!r.apiGroups?.includes('*') &&
  !!r.resources?.includes('*') &&
  !!r.verbs?.includes('*');

/** The verbs of `permission` that this rule really grants on this resource of this row. */
function grantedVerbs(
  rule: PolicyRule,
  verb: string,
  permission: Permission,
  resource: string,
  scope: Scope
): string[] {
  return permission.verbs
    .filter(pattern => verbMatches(verb, pattern))
    .map(pattern => (pattern === '*' ? verb : pattern))
    .filter(
      v =>
        !namesExclude(rule, resource, v) &&
        (scope === 'cluster' || effectiveInNamespace(permission.group, resource, v))
    );
}

/** The rows that name a permission of the triple (group, resource, verb). */
function rowHits(rule: PolicyRule, group: string, resource: string, verb: string, scope: Scope) {
  const hits: Hit[] = [];
  let listed = false;
  for (const { id, level, permissions } of ROWS) {
    for (const permission of permissions) {
      if (!groupMatches(group, permission.group)) continue;
      for (const target of permission.resources) {
        if (!resourceMatches(resource, target)) continue;
        if (!permission.verbs.some(p => verbMatches(verb, p))) continue;
        listed = true;
        if (!grantedVerbs(rule, verb, permission, target, scope).length) continue;
        const lowered =
          isNamed(rule) &&
          permission.named !== 'same' &&
          !permission.keepIfNamed?.some(n => rule.resourceNames?.includes(n));
        hits.push({
          id,
          level: lowered ? (permission.named as SecurityLevel) : level,
          lowered,
          key: resource,
          verb,
          rule,
        });
      }
    }
  }
  return { hits, listed };
}

/** R17, R21 and R22: what no row lists. */
function otherHit(rule: PolicyRule, resource: string, verb: string): Hit {
  const [id, level]: [RuleId, SecurityLevel] = DELETE_VERBS.includes(verb)
    ? ['R17', 'medium']
    : READ_VERBS.includes(verb)
    ? ['R22', 'low']
    : ['R21', 'medium'];
  return { id, level, lowered: false, key: resource, verb, rule };
}

function resourceHits(
  rule: PolicyRule,
  group: string,
  resource: string,
  verb: string,
  scope: Scope
) {
  const wildcard = group === '*' || resource.includes('*');
  // On a definite resource, look at each verb that '*' stands for.
  const verbs = verb === '*' && !wildcard ? ALL_VERBS : [verb];
  const hits: Hit[] = [];
  const reachable = (v: string) =>
    resource.includes('*') || scope === 'cluster' || effectiveInNamespace(group, resource, v);
  // R28 applies to any resource, but only to a verb written out.
  if (verb.startsWith('impersonate-on:')) {
    const action = impersonatedVerb(verb);
    if (action && reachable(action)) {
      hits.push({ id: 'R28', level: 'medium', lowered: false, key: resource, verb, rule });
    }
    return hits;
  }
  for (const v of verbs) {
    const found = rowHits(rule, group, resource, v, scope);
    // Show the rule's own '*' rather than the verbs it was expanded to.
    hits.push(...found.hits.map(h => ({ ...h, verb })));
    if (found.listed && !wildcard) continue;
    // An identity verb does nothing where no row names it.
    if (IMPERSONATION.test(v) || (verb === '*' && SPECIAL_VERBS.includes(v))) continue;
    const others = v === '*' ? ['delete', 'other', 'get'] : [v];
    for (const o of others) {
      if (!resource.includes('*') && namesExclude(rule, resource, o)) continue;
      if (!wildcard && scope === 'namespace' && !effectiveInNamespace(group, resource, o)) continue;
      hits.push({ ...otherHit(rule, resource, o), verb });
    }
  }
  return hits;
}

/** R24. */
function urlHit(rule: PolicyRule, url: string, verb: string): Hit {
  const prefix = url.endsWith('*') ? url.slice(0, -1) : url;
  const reachesSensitive = ['/logs', '/debug'].some(
    root =>
      prefix === root ||
      prefix.startsWith(`${root}/`) ||
      (url.endsWith('*') && `${root}/`.startsWith(prefix))
  );
  const level = verb === 'get' && !reachesSensitive ? 'low' : 'medium';
  return { id: 'R24', level, lowered: false, key: url, verb, rule };
}

function ruleHits(rule: PolicyRule, scope: Scope): Hit[] {
  const hits: Hit[] = [];
  const verbs = rule.verbs ?? [];
  if (scope === 'cluster') {
    for (const url of rule.nonResourceURLs ?? []) {
      hits.push(...verbs.map(verb => urlHit(rule, url, verb)));
    }
  }
  if (!rule.apiGroups?.length || !rule.resources?.length) return hits;
  if (isFullControl(rule)) {
    const full: Hit = {
      id: 'R01',
      level: 'critical-destructive',
      lowered: false,
      key: '*',
      verb: '*',
      rule,
    };
    return [...hits, full];
  }
  for (const resource of rule.resources.filter(r => !grantsNothing(r))) {
    // "impersonate:*" and the like are not wildcards to RBAC.
    for (const verb of verbs.filter(v => !(IMPERSONATION.test(v) && v.endsWith('*')))) {
      for (const group of rule.apiGroups) {
        hits.push(...resourceHits(rule, group, resource, verb, scope));
      }
      // R15.
      const effective =
        scope === 'cluster' ||
        rule.apiGroups.some(g => ALL_VERBS.some(v => effectiveInNamespace(g, resource, v)));
      if ((resource === '*' || verb === '*') && effective) {
        const lowered = isNamed(rule);
        const level = lowered ? 'medium' : 'high';
        hits.push({ id: 'R15', level, lowered, key: resource, verb, rule });
      }
    }
  }
  return hits;
}

/** The PolicyRules that authorize one of `verbs` on a resource. */
function granting(
  rules: PolicyRule[],
  scope: Scope,
  group: string,
  resource: string,
  ...verbs: string[]
): Hit[] {
  return rules.flatMap(rule => {
    if (!rule.apiGroups?.some(g => groupMatches(g, group))) return [];
    if (!rule.resources?.some(r => resourceMatches(r, resource))) return [];
    return verbs
      .filter(
        v =>
          rule.verbs?.some(rv => rv === '*' || rv === v) &&
          !namesExclude(rule, resource, v) &&
          (scope === 'cluster' || effectiveInNamespace(group, resource, v))
      )
      .map(verb => ({
        id: 'C1' as RuleId,
        level: 'critical-destructive' as SecurityLevel,
        lowered: false,
        key: resource,
        verb,
        rule,
      }));
  });
}

/** Section 5.5, over all rules that apply in one scope. */
export function findCombinations(rules: PolicyRule[], scope: Scope): Finding[] {
  if (rules.some(isFullControl)) return [];
  const get = (group: string, resource: string, ...verbs: string[]) =>
    granting(rules, scope, group, resource, ...verbs);
  const hits: Hit[] = [];
  /** Adds a combination if every part is granted. `guard` is the bind or escalate part. */
  const combine = (id: RuleId, guard: Hit[], others: Hit[][], lowered = false) => {
    if (!guard.length || others.some(part => !part.length)) return;
    const level = lowered ? 'high' : 'critical-destructive';
    hits.push(...[guard, ...others].flat().map(h => ({ ...h, id, level, lowered } as Hit)));
  };
  const names = (hit: Hit, ...wanted: string[]) =>
    !isNamed(hit.rule) || wanted.some(n => hit.rule.resourceNames!.includes(n));

  // C1: creating a binding chooses its role. Editing one cannot, so only the binding that
  // already grants cluster-admin helps.
  const bind = get(RBAC, 'clusterroles', 'bind').filter(h => names(h, 'cluster-admin'));
  combine('C1', bind, [
    [
      ...get(RBAC, 'rolebindings', 'create'),
      ...get(RBAC, 'clusterrolebindings', 'create'),
      // D7: whatever it names, it may be one that grants cluster-admin.
      ...get(RBAC, 'clusterrolebindings', 'update', 'patch'),
    ],
  ]);

  // C2: both parts must be able to name the same role.
  const overlap = (a: Hit, b: Hit) => !isNamed(b.rule) || names(a, ...b.rule.resourceNames!);
  for (const kind of ['roles', 'clusterroles']) {
    const escalate = get(RBAC, kind, 'escalate');
    const write = get(RBAC, kind, 'update', 'patch');
    const guard = escalate.filter(e => write.some(w => overlap(e, w)));
    combine(
      'C2',
      guard,
      [write.filter(w => escalate.some(e => overlap(e, w)))],
      guard.every(h => isNamed(h.rule))
    );
  }

  const SIGNER = 'kubernetes.io/kube-apiserver-client';
  combine('C3', get(CERTS, 'certificatesigningrequests', 'create'), [
    get(CERTS, 'certificatesigningrequests/approval', 'update', 'patch'),
    get(CERTS, 'signers', 'approve').filter(h => names(h, SIGNER, 'kubernetes.io/*')),
  ]);
  return toFindings(hits);
}

/** Every finding for rules that apply together in one scope. */
export function analyzeRules(rules: PolicyRule[], scope: Scope): Finding[] {
  return sortFindings([
    ...toFindings(rules.flatMap(rule => ruleHits(rule, scope))),
    ...findCombinations(rules, scope),
  ]);
}

/** S3: a role on its own is rated by what it would grant where it can be bound. */
export function analyzeRole(role: RoleLike): Finding[] {
  return analyzeRules(role.rules ?? [], role.kind === 'ClusterRole' ? 'cluster' : 'namespace');
}

export function rate(findings: readonly Finding[], complete = true): Rating {
  return { level: highestLevel(findings), findings: sortFindings(findings), complete };
}

export const rateRole = (role: RoleLike): Rating => rate(analyzeRole(role));

export const SUPERUSER_GROUP = 'system:masters';

/** B04: it comes from the group itself, so there is no PolicyRule behind it. */
export const superuserFinding = (): Finding => ({
  id: 'B04',
  level: 'critical-destructive',
  namedOnly: false,
  permissions: {},
  rules: [],
  subjects: [`Group:${SUPERUSER_GROUP}`],
});

export interface BindingAssessment {
  /** B01 to B06. */
  subjectFindings: Finding[];
  /** The role's findings as they apply in the binding's scope. */
  roleFindings: Finding[];
  rating: Rating;
}

const SUBJECT_RULES: [RuleId, (s: Subject) => boolean][] = [
  [
    'B01',
    s =>
      (s.kind === 'Group' && s.name === 'system:unauthenticated') ||
      (s.kind === 'User' && s.name === 'system:anonymous'),
  ],
  ['B02', s => s.kind === 'Group' && s.name === 'system:authenticated'],
  ['B03', s => s.kind === 'Group' && /^system:serviceaccounts(:|$)/.test(s.name)],
  ['B04', s => s.kind === 'Group' && s.name === SUPERUSER_GROUP],
  ['B06', s => s.name.includes('*')],
];

/** B01 to B06 for these subjects. `significant`: what they get is medium or higher. */
export function findSubjectFindings(subjects: Subject[], significant: boolean): Finding[] {
  return sortFindings(
    SUBJECT_RULES.flatMap(([id, applies]): Finding[] => {
      const matched = subjects.filter(applies);
      if (!matched.length) return [];
      if (id === 'B04') return [superuserFinding()];
      const level = id !== 'B06' && significant ? 'high' : 'low';
      const names = matched.map(s => `${s.kind}:${s.name}`);
      return [{ id, level, namedOnly: false, permissions: {}, rules: [], subjects: names }];
    })
  );
}

export const isSignificant = (findings: readonly Finding[]) =>
  getLevelPriority(highestLevel(findings)) >= getLevelPriority('medium');

/** Section 6. Without `role` (missing or unreadable) the rating is incomplete (B07). */
export function assessBinding(binding: BindingLike, role?: RoleLike): BindingAssessment {
  const scope = binding.kind === 'ClusterRoleBinding' ? 'cluster' : 'namespace';
  const roleFindings = role ? analyzeRules(role.rules ?? [], scope) : [];
  const subjectFindings = findSubjectFindings(binding.subjects ?? [], isSignificant(roleFindings));
  return {
    subjectFindings,
    roleFindings,
    rating: rate([...subjectFindings, ...roleFindings], !!role),
  };
}
