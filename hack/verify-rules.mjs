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

// Checks the claims that docs/security-analysis-rules.md makes about Kubernetes against a real
// API server. It creates RBAC objects, so it only runs against a kind cluster made for it:
//
//   kind create cluster --name scratch --kubeconfig /tmp/scratch
//   node hack/verify-rules.mjs /tmp/scratch

import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const config = process.argv[2];
if (!config) throw new Error('usage: node hack/verify-rules.mjs <kubeconfig of a kind cluster>');

function run(args, input, file = config) {
  try {
    const out = execFileSync('kubectl', ['--kubeconfig', file, ...args], {
      input,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    return { ok: true, out: out.toString() };
  } catch (e) {
    return { ok: false, out: `${e.stdout}${e.stderr}` };
  }
}

const context = run(['config', 'current-context']).out.trim();
if (!context.startsWith('kind-')) throw new Error(`refusing to write to context ${context}`);

const apply = object => {
  const result = run(['apply', '-f', '-'], JSON.stringify(object));
  if (!result.ok) throw new Error(result.out);
};
const RBAC = 'rbac.authorization.k8s.io';
const NS = 'verify-rules';
const PREFIX = 'verify-';
let users = 0;

/** A new user with these rules, through a ClusterRoleBinding or a RoleBinding in NS. */
function grant(rules, namespaced = false, subject) {
  const name = `${PREFIX}${Date.now()}-${users++}`;
  apply({ apiVersion: `${RBAC}/v1`, kind: 'ClusterRole', metadata: { name }, rules });
  apply({
    apiVersion: `${RBAC}/v1`,
    kind: namespaced ? 'RoleBinding' : 'ClusterRoleBinding',
    metadata: { name, ...(namespaced && { namespace: NS }) },
    roleRef: { apiGroup: RBAC, kind: 'ClusterRole', name },
    subjects: [subject ?? { apiGroup: RBAC, kind: 'User', name }],
  });
  return name;
}
const rule = (group, resources, verbs, resourceNames) => ({
  apiGroups: [group],
  resources: resources.split(' '),
  verbs: verbs.split(' '),
  ...(resourceNames && { resourceNames }),
});

/** What the authorizer answers for one request. */
function allowed(user, attributes, groups) {
  const review = {
    apiVersion: 'authorization.k8s.io/v1',
    kind: 'SubjectAccessReview',
    spec: { user, groups, ...attributes },
  };
  const result = run(['create', '-f', '-', '-o', 'json'], JSON.stringify(review));
  if (!result.ok) throw new Error(result.out);
  return JSON.parse(result.out).status.allowed;
}
const resource = (verb, name, extra = {}) => ({
  resourceAttributes: { group: '', resource: name, verb, ...extra },
});

let failures = 0;
function check(claim, actual, expected) {
  const ok = actual === expected;
  if (!ok) failures++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${claim}`);
}
const sleep = () => execFileSync('sleep', ['1']);
/** The authorizer learns of new bindings a moment after they are written. */
const settled =
  fn =>
  (...args) => (sleep(), fn(...args));
const can = settled(allowed);
const attempt = settled((args, input) => run(args, input));

run(['create', 'namespace', NS]);

// Section 2: matching.
let u = grant([rule('', 'pods/*', 'get')]);
check('M3 "pods/*" grants nothing', can(u, resource('get', 'pods', { subresource: 'log' })), false);
u = grant([rule('', '*/log', 'get')]);
check('M3 "*/log" matches', can(u, resource('get', 'pods', { subresource: 'log' })), true);
u = grant([rule('*', 'pods', 'create deletecollection', ['x'])]);
check('M4 names never grant create', can(u, resource('create', 'pods')), false);
check('M4 names never grant deletecollection', can(u, resource('deletecollection', 'pods')), false);
u = grant([{ nonResourceURLs: ['/debug/*'], verbs: ['get'] }]);
const url = path => ({ nonResourceAttributes: { path, verb: 'get' } });
check('M5 a trailing * is a prefix', can(u, url('/debug/pprof')), true);
check('M5 and only a prefix', can(u, url('/debugger')), false);

// Section 3: scope.
u = grant([rule('', 'nodes namespaces namespaces/finalize serviceaccounts', '*')], true);
const own = { namespace: NS, name: NS };
check('S2 no cluster-scoped resource', can(u, resource('delete', 'nodes')), false);
check('S2 own Namespace', can(u, resource('delete', 'namespaces', own)), true);
check(
  'S2 own Namespace finalize',
  can(u, resource('update', 'namespaces', { ...own, subresource: 'finalize' })),
  true
);
u = grant([rule(RBAC, 'clusterroles', 'bind')], true);
check(
  'S2 bind on clusterroles',
  can(u, resource('bind', 'clusterroles', { group: RBAC, namespace: NS })),
  true
);

// B04.
check(
  'B04 system:masters needs no binding',
  can('nobody', resource('delete', 'nodes'), ['system:masters']),
  true
);

// Section 5: what a permission really gives.
run(['-n', NS, 'create', 'secret', 'generic', 'canary', '--from-literal=key=canary']);
const CANARY = Buffer.from('canary').toString('base64');
u = grant([rule('', 'secrets', 'deletecollection')]);
const deleted = attempt(['delete', `--raw=/api/v1/namespaces/${NS}/secrets`, `--as=${u}`]);
check('R04 deletecollection returns the Secrets', deleted.out.includes(CANARY), true);

// Section 5.5: combinations.
const binding = (kind, name, role, user) =>
  JSON.stringify({
    apiVersion: `${RBAC}/v1`,
    kind,
    metadata: { name, ...(kind === 'RoleBinding' && { namespace: NS }) },
    roleRef: { apiGroup: RBAC, kind: 'ClusterRole', name: role },
    subjects: [{ apiGroup: RBAC, kind: 'User', name: user }],
  });
const create = (user, text) => attempt(['create', '-f', '-', `--as=${user}`], text).ok;
const patch = (user, args) => attempt(['patch', ...args, `--as=${user}`]).ok;
const bind = names => rule(RBAC, 'clusterroles', 'bind', names);

u = grant([bind(), rule(RBAC, 'clusterrolebindings', 'create')]);
check(
  'C1 bind and create reaches cluster-admin',
  create(u, binding('ClusterRoleBinding', `${u}-x`, 'cluster-admin', u)),
  true
);
u = grant([bind(['cluster-admin']), rule(RBAC, 'clusterrolebindings', 'create')]);
check(
  'C1 naming cluster-admin is enough',
  create(u, binding('ClusterRoleBinding', `${u}-x`, 'cluster-admin', u)),
  true
);
u = grant([rule(RBAC, 'roles', 'bind'), rule(RBAC, 'clusterrolebindings', 'create')]);
check(
  'C1 bind on roles cannot bind cluster-admin',
  create(u, binding('ClusterRoleBinding', `${u}-x`, 'cluster-admin', u)),
  false
);
const addMe = user => [
  'clusterrolebinding',
  'cluster-admin',
  '--type=json',
  `-p=[{"op":"add","path":"/subjects/-","value":{"apiGroup":"${RBAC}","kind":"User","name":"${user}"}}]`,
];
u = grant([bind(), rule(RBAC, 'clusterrolebindings', 'get patch')]);
check('C1 bind and patch joins the cluster-admin binding', patch(u, addMe(u)), true);

const other = grant([rule('', 'pods', 'get')], true);
u = grant([bind(), rule(RBAC, 'rolebindings', 'get patch update')]);
check(
  'C1 roleRef cannot be changed',
  patch(u, [
    'rolebinding',
    other,
    '-n',
    NS,
    '--type=merge',
    `-p={"roleRef":{"name":"cluster-admin"}}`,
  ]),
  false
);

const target = grant([rule('', 'pods', 'get')]);
const widen = [
  'clusterrole',
  target,
  '--type=json',
  '-p=[{"op":"add","path":"/rules/-","value":{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}}]',
];
u = grant([
  rule(RBAC, 'clusterroles', 'escalate', ['something-else']),
  rule(RBAC, 'clusterroles', 'get patch', [target]),
]);
check('C2 names that do not overlap', patch(u, widen), false);
u = grant([rule(RBAC, 'clusterroles', 'escalate get patch', [target])]);
check('C2 names that overlap', patch(u, widen), true);

// C3: only an approver for the client signer can approve a client certificate.
const CERTS = 'certificates.k8s.io';
const CLIENT = 'kubernetes.io/kube-apiserver-client';
const temp = mkdtempSync(join(tmpdir(), 'verify-csr-'));
const request = execFileSync(
  'openssl',
  ['req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=someone', '-keyout', 'key.pem'],
  { cwd: temp, stdio: ['pipe', 'pipe', 'pipe'] }
);
rmSync(temp, { recursive: true });
const approves = signer => {
  const user = grant([
    rule(CERTS, 'certificatesigningrequests', 'create get'),
    rule(CERTS, 'certificatesigningrequests/approval', 'update'),
    rule(CERTS, 'signers', 'approve', [signer]),
  ]);
  const csr = {
    apiVersion: `${CERTS}/v1`,
    kind: 'CertificateSigningRequest',
    metadata: { name: user },
    spec: { request: request.toString('base64'), signerName: CLIENT, usages: ['client auth'] },
  };
  create(user, JSON.stringify(csr));
  const result = attempt(['certificate', 'approve', user, `--as=${user}`]).ok;
  run(['delete', 'certificatesigningrequest', user]);
  return result;
};
check('C3 another signer is not enough', approves('example.com/serving'), false);
check('C3 the client signer is', approves(CLIENT), true);
check('C3 so is its whole domain', approves('kubernetes.io/*'), true);

// R26 and R28: constrained impersonation needs both halves. Beta from 1.36.
const server = JSON.parse(run(['version', '-o', 'json']).out).serverVersion;
if (Number(server.minor) >= 36) {
  const directory = mkdtempSync(join(tmpdir(), 'verify-rules-'));
  const view = JSON.parse(run(['config', 'view', '--raw', '--minify', '-o', 'json']).out);
  const jane = grant([rule('', 'pods', 'list')], true);

  /** A kubeconfig for a ServiceAccount with these rules: it can only impersonate for real. */
  const asServiceAccount = (name, identity, action) => {
    run(['-n', NS, 'create', 'serviceaccount', name]);
    const subject = { kind: 'ServiceAccount', name, namespace: NS };
    if (identity) {
      grant(
        [rule('authentication.k8s.io', 'users', 'impersonate:user-info', [jane])],
        false,
        subject
      );
    }
    if (action) grant([rule('', 'pods', 'impersonate-on:user-info:list')], true, subject);
    const token = run(['-n', NS, 'create', 'token', name]).out.trim();
    const file = join(directory, name);
    writeFileSync(
      file,
      JSON.stringify({ ...view, users: [{ name: view.users[0].name, user: { token } }] }),
      { mode: 0o600 }
    );
    return file;
  };
  const listsAsJane = file => {
    sleep();
    sleep();
    return run(['-n', NS, 'get', 'pods', `--as=${jane}`], undefined, file).ok;
  };
  check('R26 identity alone does nothing', listsAsJane(asServiceAccount('id', true, false)), false);
  check('R28 action alone does nothing', listsAsJane(asServiceAccount('act', false, true)), false);
  check('R26 and R28 together work', listsAsJane(asServiceAccount('both', true, true)), true);
  rmSync(directory, { recursive: true });
}

// Clean up what was made, including the subject added to cluster-admin.
const subjects = JSON.parse(
  run(['get', 'clusterrolebinding', 'cluster-admin', '-o', 'json']).out
).subjects.filter(s => !s.name.startsWith(PREFIX));
run([
  'patch',
  'clusterrolebinding',
  'cluster-admin',
  '--type=merge',
  `-p=${JSON.stringify({ subjects })}`,
]);
for (const kind of ['clusterrolebinding', 'clusterrole']) {
  const names = run(['get', kind, '-o', 'name']).out.split('\n');
  const made = names.filter(n => n.includes(`/${PREFIX}`));
  if (made.length) run(['delete', ...made]);
}
run(['delete', 'namespace', NS, '--wait=false']);

console.log(`\nKubernetes ${server.gitVersion}: ${failures} claim(s) failed`);
process.exit(failures ? 1 : 0);
