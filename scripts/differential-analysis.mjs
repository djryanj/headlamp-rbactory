// Runs the original analyses (../k8s-rbactory-frontend, read-only) and the ports over the same
// inputs and reports differences. Parity evidence; needs both repos.
//
//   node --no-warnings scripts/differential-analysis.mjs [objects.json ...]
//
// Extra arguments are `kubectl get ... -o json` lists of real objects.

import { readFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
import * as originalSeverity from '../../k8s-rbactory-frontend/src/types/security.types.ts';
import * as original from '../../k8s-rbactory-frontend/src/components/RBACVisualizer/utils/securityAnalysis.ts';
import { analyzeRoleSecurity } from '../src/rbac/analysis/roleAnalysis.ts';
import * as severity from '../src/rbac/analysis/severity.ts';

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
        })),
});

// The one intended text change (see WORKLOG.md): an em dash became a comma.
const normalize = issues =>
  issues.map(i => ({ ...i, description: i.description.replace('—', ', ') }));

let differences = 0;
const seenTypes = new Set();
function compare(name, expected, actual, input) {
  expected.forEach(i => seenTypes.add(i.details.type));
  if (isDeepStrictEqual(normalize(expected), actual)) return;
  if (differences++ < 3) console.log('DIFFERENT', name, JSON.stringify({ input, expected, actual }));
}

const real = process.argv
  .slice(2)
  .flatMap(file => JSON.parse(readFileSync(file, 'utf8')).items);
const roles = real.filter(o => o.kind === 'Role' || o.kind === 'ClusterRole');
const randomCount = 50000;

for (const role of [...roles, ...Array.from({ length: randomCount }, randomRole)]) {
  compare('role', original.analyzeRoleSecurity(role), analyzeRoleSecurity(role), role);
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
console.log(`issue types exercised: ${[...seenTypes].sort().join(', ')}`);
console.log(`differences: ${differences}`);
process.exitCode = differences ? 1 : 0;
