// Runs the original analyses (../k8s-rbactory-frontend, read-only) and the ports over the same
// inputs and reports differences. Parity evidence; needs both repos.
//
//   node --no-warnings scripts/differential-analysis.mjs [objects.json ...]
//
// Extra arguments are `kubectl get ... -o json` lists of real objects.

import { readFileSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { isDeepStrictEqual } from 'node:util';
import * as originalSeverity from '../../k8s-rbactory-frontend/src/types/security.types.ts';
import * as original from '../../k8s-rbactory-frontend/src/components/RBACVisualizer/utils/securityAnalysis.ts';

// The ports use extensionless imports, which Node does not resolve by itself.
registerHooks({
  resolve: (specifier, context, next) =>
    next(/^\.\.?\/[^.]*$/.test(specifier) ? `${specifier}.ts` : specifier, context),
});
const { analyzeBindingSecurity } = await import('../src/rbac/analysis/bindingAnalysis.ts');
const { analyzePrincipalSecurity } = await import('../src/rbac/analysis/principalAnalysis.ts');
const { analyzeResourceAccessSecurity } = await import(
  '../src/rbac/analysis/resourceAccessAnalysis.ts'
);
const { analyzeRoleSecurity } = await import('../src/rbac/analysis/roleAnalysis.ts');
const severity = await import('../src/rbac/analysis/severity.ts');

// Seeded, so that a failure can be reproduced.
let seed = 42;
const random = n => {
  seed = (seed * 48271) % 2147483647;
  return seed % n;
};
const pick = items => items[random(items.length)];
/** undefined (field omitted) or up to `max` picks, repeats allowed. */
const some = (items, max) =>
  random(8) === 0 ? undefined : Array.from({ length: random(max + 1) }, () => pick(items));

const API_GROUPS = ['', '*', 'apps', 'rbac.authorization.k8s.io'];
const RESOURCES = [
  '*', 'pods', 'deployments', 'secrets', 'configmaps', 'serviceaccounts', 'roles',
  'clusterroles', 'rolebindings', 'clusterrolebindings', 'pods/log',
];
const VERBS = [
  '*', 'get', 'list', 'watch', 'create', 'update', 'patch', 'delete', 'deletecollection',
  'bind', 'escalate', 'impersonate',
];

const randomRole = () => ({
  kind: pick(['Role', 'ClusterRole']),
  rules:
    random(20) === 0
      ? undefined
      : Array.from({ length: random(5) }, () => ({
          apiGroups: some(API_GROUPS, 2),
          resources: some(RESOURCES, 4),
          verbs: some(VERBS, 4),
          resourceNames: random(4) === 0 ? ['one'] : undefined,
        })),
});

// Intended differences (see WORKLOG.md): em dashes became commas, and three rating changes. A
// "*" verb counts as every verb, and a "*" resource includes the sensitive ones: where a role has
// one, the findings this changes are left out of the comparison. Access limited to named objects
// is rated lower: where a role names objects, severity is not compared for those findings.
const WILDCARD_CHANGES = ['sensitive-resources', 'destructive-verbs', 'rbac-modification'];
const NAMED_CHANGES = ['sensitive-resources', 'destructive-verbs'];
// `merged`: principals keep the most severe finding of a type, which may come from another role.
const normalize = (issues, roles, merged) => {
  const rules = roles.flatMap(r => r?.rules ?? []);
  const omitted = [
    ...(rules.some(r => r.verbs?.includes('*')) ? WILDCARD_CHANGES : []),
    ...(rules.some(r => r.resources?.includes('*')) ? ['sensitive-resources'] : []),
  ];
  const named = rules.some(r => r.resourceNames?.length);
  return issues
    .filter(i => !omitted.includes(i.details.type))
    .map(i => {
      const issue = { ...i, description: i.description.replace('—', ', ') };
      if (named && NAMED_CHANGES.includes(i.details.type)) {
        if (merged) return i.details.type;
        const { namedOnly, ...details } = i.details;
        return { ...issue, severity: 'any', details };
      }
      return issue;
    });
};

let differences = 0;
const seenTypes = new Set();
function compare(name, expected, actual, input, roles = []) {
  expected.forEach(i => seenTypes.add(i.details.type));
  if (isDeepStrictEqual(
      normalize(expected, roles, name === 'principal'),
      normalize(actual, roles, name === 'principal')
    )) return;
  if (differences++ < 3) console.log('DIFFERENT', name, JSON.stringify({ input, expected, actual }));
}

const real = process.argv
  .slice(2)
  .flatMap(file => JSON.parse(readFileSync(file, 'utf8')).items);
const roles = real.filter(o => o.kind === 'Role' || o.kind === 'ClusterRole');
const randomCount = 50000;

for (const role of [...roles, ...Array.from({ length: randomCount }, randomRole)]) {
  compare('role', original.analyzeRoleSecurity(role), analyzeRoleSecurity(role), role, [role]);
}

const SUBJECTS = [
  { kind: 'User', name: 'ann' },
  { kind: 'User', name: 'team-*' },
  { kind: 'Group', name: '*' },
  { kind: 'Group', name: 'system:authenticated' },
  { kind: 'Group', name: 'system:unauthenticated' },
  { kind: 'User', name: 'system:authenticated' },
  { kind: 'ServiceAccount', name: 'default', namespace: 'demo' },
];
const randomBinding = () => ({
  kind: pick(['RoleBinding', 'ClusterRoleBinding']),
  roleRef:
    random(10) === 0 ? undefined : { kind: 'ClusterRole', name: pick(['view', 'cluster-admin']) },
  subjects: some(SUBJECTS, 3),
});

const bindings = real.filter(o => o.kind === 'RoleBinding' || o.kind === 'ClusterRoleBinding');
const randomBindings = Array.from({ length: randomCount }, randomBinding);
for (const binding of [...bindings, ...randomBindings]) {
  const role = random(3) === 0 ? undefined : randomRole();
  compare(
    'binding',
    original.analyzeBindingSecurity(binding, role),
    analyzeBindingSecurity(binding, role),
    { binding, role },
    [role]
  );
}

for (let n = 0; n < randomCount; n++) {
  const principal = pick(SUBJECTS);
  const boundRoles = Array.from({ length: random(4) }, randomRole);
  compare(
    'principal',
    original.analyzePrincipalSecurity(principal, boundRoles),
    analyzePrincipalSecurity(principal, boundRoles),
    { principal, boundRoles },
    boundRoles
  );
}

const KINDS = ['Pod', 'Secret', 'ConfigMap', 'ServiceAccount', 'PersistentVolume', 'Deployment'];
for (let n = 0; n < randomCount; n++) {
  const resource = { kind: pick(KINDS), name: 'x' };
  const grants = Array.from({ length: random(12) }, () => ({
    principal: pick(SUBJECTS),
    scope: pick(['cluster', 'namespace']),
    verbs: some(VERBS, 3) ?? [],
  }));
  compare(
    'access',
    original.analyzeResourceAccessSecurity(resource, grants),
    analyzeResourceAccessSecurity(resource, grants),
    { resource, grants }
  );
}

// Severity helpers, over shuffled lists of every level.
const LEVELS = ['critical-destructive', 'critical-sensitive', 'high', 'medium', 'low', 'safe'];
const HELPERS = ['getIssuePriority', 'isCriticalIssue', 'isHighRiskIssue'];
for (let n = 0; n < 1000; n++) {
  const issues = Array.from({ length: random(8) }, (_, id) => ({ id, severity: pick(LEVELS) }));
  const results = module => [
    module.sortIssuesBySeverity(issues),
    ...HELPERS.map(helper => issues.map(i => module[helper](i))),
  ];
  if (!isDeepStrictEqual(results(originalSeverity), results(severity))) differences++;
}

console.log(`roles: ${roles.length} real, ${randomCount} random`);
console.log(`bindings: ${bindings.length} real, ${randomCount} random`);
console.log(`principals: ${randomCount} random, resource access: ${randomCount} random`);
console.log(`issue types exercised: ${[...seenTypes].sort().join(', ')}`);
console.log(`differences: ${differences}`);
process.exitCode = differences ? 1 : 0;
