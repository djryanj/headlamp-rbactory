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
// New each time: a namespace of an earlier run may still be terminating.
const NS = `verify-rules-${Date.now()}`;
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
/** Refused by authorization, not failed for some other reason. */
const forbidden = result => !result.ok && /forbidden/i.test(result.out);
const sleep = () => execFileSync('sleep', ['1']);
/** The authorizer learns of new bindings a moment after they are written. */
const settled =
  fn =>
  (...args) => (sleep(), fn(...args));
const can = settled(allowed);
const attempt = settled((args, input) => run(args, input));

let server;
try {
  run(['create', 'namespace', NS]);

  // Without this, a binding to every user would make refusals impossible and grants meaningless.
  const nobody = `${PREFIX}nobody`;
  for (const [verb, name] of [
    ['get', 'secrets'],
    ['delete', 'nodes'],
    ['create', 'pods'],
  ]) {
    // As a signed-in user: fixtures often bind to system:authenticated.
    if (allowed(nobody, resource(verb, name, { namespace: NS }), ['system:authenticated'])) {
      throw new Error(`a user with no bindings may ${verb} ${name}: use a cluster made for this`);
    }
  }

  // Section 2: matching.
  let u = grant([rule('', 'pods/*', 'get')]);
  check(
    'M3 "pods/*" grants nothing',
    can(u, resource('get', 'pods', { subresource: 'log' })),
    false
  );
  u = grant([rule('', '*/log', 'get')]);
  check('M3 "*/log" matches', can(u, resource('get', 'pods', { subresource: 'log' })), true);
  u = grant([rule('*', 'pods', 'create deletecollection', ['x'])]);
  check('M4 names never grant create', can(u, resource('create', 'pods')), false);
  u = grant([rule('', 'secrets', 'deletecollection', ['x'])]);
  const narrowed = `/api/v1/namespaces/${NS}/secrets?fieldSelector=metadata.name%3Dx`;
  check(
    'M4 names never grant deletecollection',
    forbidden(attempt(['delete', `--raw=${narrowed}`, `--as=${u}`])),
    true
  );
  u = grant([{ nonResourceURLs: ['/debug/*'], verbs: ['get'] }]);
  const url = path => ({ nonResourceAttributes: { path, verb: 'get' } });
  check('M5 a trailing * is a prefix', can(u, url('/debug/pprof')), true);
  check('M5 and only a prefix', can(u, url('/debugger')), false);

  // Section 3: scope. Real requests, so that the server says which namespace each is in.
  u = grant(
    [rule('', 'nodes namespaces namespaces/finalize serviceaccounts secrets', 'get list update')],
    true
  );
  const as = (user, ...args) => attempt([...args, `--as=${user}`]);
  check('S2 no cluster-scoped resource', forbidden(as(u, 'get', '--raw=/api/v1/nodes')), true);
  check('S2 own Namespace', as(u, 'get', `--raw=/api/v1/namespaces/${NS}`).ok, true);
  const namespaceNow = run(['get', `--raw=/api/v1/namespaces/${NS}`]).out;
  check(
    'S2 own Namespace finalize',
    attempt(
      ['replace', `--raw=/api/v1/namespaces/${NS}/finalize`, '-f', '-', `--as=${u}`],
      namespaceNow
    ).ok,
    true
  );
  const local = (name, role) =>
    JSON.stringify({
      apiVersion: `${RBAC}/v1`,
      kind: 'RoleBinding',
      metadata: { name, namespace: NS },
      roleRef: { apiGroup: RBAC, kind: 'ClusterRole', name: role },
      subjects: [{ apiGroup: RBAC, kind: 'User', name }],
    });
  u = grant([rule('', 'namespaces', 'watch')], true);
  const watched = `--raw=/api/v1/watch/namespaces/${NS}?timeoutSeconds=1`;
  check('S2 watch own Namespace, by the older path', as(u, 'get', watched).ok, true);
  const otherNs = '--raw=/api/v1/watch/namespaces/default?timeoutSeconds=1';
  check('S2 and no other Namespace', forbidden(as(u, 'get', otherNs)), true);
  u = grant([rule(RBAC, 'clusterroles', 'bind'), rule(RBAC, 'rolebindings', 'create')], true);
  check('S2 control: no Secrets before binding', as(u, 'get', 'secrets', '-n', NS).ok, false);
  check(
    'S2 bind through a RoleBinding takes effect',
    attempt(['create', '-f', '-', `--as=${u}`], local(`${u}-x`, 'admin')).ok,
    true
  );

  // B04.
  check(
    'B04 system:masters needs no binding',
    can('nobody', resource('delete', 'nodes'), ['system:masters']),
    true
  );

  // R03: only the group is special.
  check(
    'R03 a user named system:masters has no rights',
    can('system:masters', resource('delete', 'nodes'), ['system:authenticated']),
    false
  );

  // Section 5: what a permission really gives.
  run(['-n', NS, 'create', 'secret', 'generic', 'canary', '--from-literal=key=canary']);
  const CANARY = Buffer.from('canary').toString('base64');
  u = grant([rule('', 'secrets', 'deletecollection')]);
  const deleted = attempt(['delete', `--raw=/api/v1/namespaces/${NS}/secrets`, `--as=${u}`]);
  check('R04 deletecollection returns the Secrets', deleted.out.includes(CANARY), true);
  run(['-n', NS, 'create', 'secret', 'generic', 'canary', '--from-literal=key=canary']);
  u = grant([rule('', 'secrets', 'delete')]);
  const one = attempt(['delete', `--raw=/api/v1/namespaces/${NS}/secrets/canary`, `--as=${u}`]);
  check('R04 deleting one does not', one.ok && !one.out.includes(CANARY), true);

  // R06: a Job's pod template cannot be changed.
  run(['-n', NS, 'create', 'job', 'probe', '--image=registry.k8s.io/pause:3.10']);
  const image = '{"op":"replace","path":"/spec/template/spec/containers/0/image","value":"other"}';
  const edited = run(['-n', NS, 'patch', 'job', 'probe', '--type=json', `-p=[${image}]`]);
  check('R06 a Job cannot be made to run something else', /immutable/.test(edited.out), true);

  // Section 5.5: combinations.
  const binding = (kind, name, role, user) =>
    JSON.stringify({
      apiVersion: `${RBAC}/v1`,
      kind,
      metadata: { name, ...(kind === 'RoleBinding' && { namespace: NS }) },
      roleRef: { apiGroup: RBAC, kind: 'ClusterRole', name: role },
      subjects: [{ apiGroup: RBAC, kind: 'User', name: user }],
    });
  const create = (user, text) => attempt(['create', '-f', '-', `--as=${user}`], text);
  const patch = (user, args) => attempt(['patch', ...args, `--as=${user}`]);
  const bind = names => rule(RBAC, 'clusterroles', 'bind', names);

  u = grant([bind(), rule(RBAC, 'clusterrolebindings', 'create')]);
  check(
    'C1 bind and create reaches cluster-admin',
    create(u, binding('ClusterRoleBinding', `${u}-x`, 'cluster-admin', u)).ok,
    true
  );
  u = grant([bind(['cluster-admin']), rule(RBAC, 'clusterrolebindings', 'create')]);
  check(
    'C1 naming cluster-admin is enough',
    create(u, binding('ClusterRoleBinding', `${u}-x`, 'cluster-admin', u)).ok,
    true
  );
  u = grant([rule(RBAC, 'roles', 'bind'), rule(RBAC, 'clusterrolebindings', 'create')]);
  check(
    'C1 bind on roles cannot bind cluster-admin',
    forbidden(create(u, binding('ClusterRoleBinding', `${u}-x`, 'cluster-admin', u))),
    true
  );
  const addMe = user => [
    'clusterrolebinding',
    'cluster-admin',
    '--type=json',
    `-p=[{"op":"add","path":"/subjects/-","value":{"apiGroup":"${RBAC}","kind":"User","name":"${user}"}}]`,
  ];
  u = grant([bind(), rule(RBAC, 'clusterrolebindings', 'get patch')]);
  check('C1 bind and patch joins the cluster-admin binding', patch(u, addMe(u)).ok, true);
  u = grant([bind(['view']), rule(RBAC, 'clusterrolebindings', 'create get patch')]);
  check(
    'C1 bind limited to view cannot create a cluster-admin binding',
    forbidden(create(u, binding('ClusterRoleBinding', `${u}-x`, 'cluster-admin', u))),
    true
  );
  check('C1 nor join the existing one', forbidden(patch(u, addMe(u))), true);

  // D7: the binding named cluster-admin is not the only one that grants it.
  const second = `${PREFIX}second-admin`;
  apply({
    apiVersion: `${RBAC}/v1`,
    kind: 'ClusterRoleBinding',
    metadata: { name: second },
    roleRef: { apiGroup: RBAC, kind: 'ClusterRole', name: 'cluster-admin' },
    subjects: [{ apiGroup: RBAC, kind: 'User', name: `${PREFIX}someone` }],
  });
  u = grant([bind(['cluster-admin']), rule(RBAC, 'clusterrolebindings', 'get patch', [second])]);
  const joinSecond = addMe(u).map(a => (a === 'cluster-admin' ? second : a));
  check('C1 bind and patch joins another cluster-admin binding', patch(u, joinSecond).ok, true);

  const other = grant([rule('', 'pods', 'get')], true);
  u = grant([bind(), rule(RBAC, 'rolebindings', 'get patch update')]);
  const moved = patch(u, [
    'rolebinding',
    other,
    '-n',
    NS,
    '--type=merge',
    `-p={"roleRef":{"name":"cluster-admin"}}`,
  ]);
  check('C1 roleRef cannot be changed', /cannot change roleRef/.test(moved.out), true);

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
  check('C2 names that do not overlap', forbidden(patch(u, widen)), true);
  u = grant([rule(RBAC, 'clusterroles', 'escalate get patch', [target])]);
  check('C2 names that overlap', patch(u, widen).ok, true);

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
    const result = attempt(['certificate', 'approve', user, `--as=${user}`]);
    run(['delete', 'certificatesigningrequest', user]);
    return result;
  };
  check('C3 another signer is not enough', forbidden(approves('example.com/serving')), true);
  check('C3 the client signer is', approves(CLIENT).ok, true);
  check('C3 so is its whole domain', approves('kubernetes.io/*').ok, true);

  // R26 and R28: constrained impersonation needs both halves. Beta from 1.36.
  server = JSON.parse(run(['version', '-o', 'json']).out).serverVersion;
  if (Number(server.minor) >= 36) {
    const directory = mkdtempSync(join(tmpdir(), 'verify-rules-'));
    const view = JSON.parse(run(['config', 'view', '--raw', '--minify', '-o', 'json']).out);
    const jane = grant([rule('', 'pods', 'list')], true);

    /** A kubeconfig for a ServiceAccount with these rules: it can only impersonate for real. */
    const asServiceAccount = (name, identity, action) => {
      run(['-n', NS, 'create', 'serviceaccount', name]);
      const subject = { kind: 'ServiceAccount', name, namespace: NS };
      if (identity) {
        grant([rule('authentication.k8s.io', 'users', identity, [jane])], false, subject);
      }
      if (action) grant([rule('', 'pods', action)], true, subject);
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
      return run(['-n', NS, 'get', 'pods', `--as=${jane}`], undefined, file);
    };
    const ID = 'impersonate:user-info';
    const ACT = 'impersonate-on:user-info:list';
    const refused = (name, identity, action) =>
      forbidden(listsAsJane(asServiceAccount(name, identity, action)));
    check('R26 identity alone does nothing', refused('id', ID), true);
    check('R28 action alone does nothing', refused('act', undefined, ACT), true);
    check('R26 and R28 together work', listsAsJane(asServiceAccount('both', ID, ACT)).ok, true);
    check('R26 "impersonate:*" is not a wildcard', refused('star', 'impersonate:*', ACT), true);
    check(
      'R26 the mode of another resource does nothing',
      refused('mode', 'impersonate:serviceaccount', ACT),
      true
    );
    check(
      'R28 "impersonate-on:*" is not a wildcard',
      refused('on-star', ID, 'impersonate-on:*'),
      true
    );
    rmSync(directory, { recursive: true });
  }
} finally {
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
}

console.log(`\nKubernetes ${server.gitVersion}: ${failures} claim(s) failed`);
process.exit(failures ? 1 : 0);
