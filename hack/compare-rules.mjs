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

// Compares the analysis with a real authorizer. It generates random roles, asks the API server
// which requests each one permits, and checks both directions:
//   - missed: a permitted request whose rule (docs/security-analysis-rules.md) is not reported;
//   - unfounded: a reported rule for which no request is permitted.
// It also checks "who can" (section 8): the role's user is listed for a request exactly when the
// server permits it.
// REQUESTS below restates the rules as requests. It is written from the document, not from
// src/rbac/analysis/catalogue.ts, so that the two can disagree. Levels are not compared.
//
// It creates RBAC objects, so it only runs against a kind cluster made for it:
//   node hack/compare-rules.mjs <kubeconfig> [number of roles] [seed]

import { execFileSync, spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';

const [config, count = '600', seedArg = '1'] = process.argv.slice(2);
if (!config) throw new Error('usage: node hack/compare-rules.mjs <kubeconfig> [roles] [seed]');

const kubectl = (args, input) =>
  execFileSync('kubectl', ['--kubeconfig', config, ...args], {
    input,
    stdio: ['pipe', 'pipe', 'pipe'],
    maxBuffer: 1 << 28,
  }).toString();
const context = kubectl(['config', 'current-context']).trim();
if (!context.startsWith('kind-')) throw new Error(`refusing to write to context ${context}`);

const out = mkdtempSync(join(tmpdir(), 'compare-rules-'));
await build({
  stdin: {
    contents: ['analysis/analyze', 'graph/whoCan', 'graph/roleRef']
      .map(module => `export * from './src/rbac/${module}';`)
      .join(''),
    resolveDir: '.',
  },
  outfile: join(out, 'analyze.mjs'),
  bundle: true,
  format: 'esm',
  logLevel: 'warning',
});
const { analyzeRules, indexRoles, whoCan } = await import(
  pathToFileURL(join(out, 'analyze.mjs')).href
);
rmSync(out, { recursive: true });

const RBAC = 'rbac.authorization.k8s.io';
const AUTHN = 'authentication.k8s.io';
const AUTHZ = 'authorization.k8s.io';
const CERTS = 'certificates.k8s.io';
const ADMISSION = 'admissionregistration.k8s.io';
const APIEXT = 'apiextensions.k8s.io';
const APIREG = 'apiregistration.k8s.io';
const CLIENT_SIGNER = ['kubernetes.io/kube-apiserver-client', 'kubernetes.io/*'];
const NS = `compare-rules-${Date.now()}`;
const LABEL = 'compare-rules';

const words = text => text.split(' ');
const READ = words('get list watch');
const WRITE = words('create update patch');
const DELETE = words('delete deletecollection');

/** S5, from the server's own discovery, plus the virtual resources it does not list. */
const clusterScoped = new Set(
  kubectl(['api-resources', '--namespaced=false', '-o', 'wide', '--no-headers'])
    .trim()
    .split('\n')
    .map(line => {
      const fields = line.split(/\s+/);
      const version = fields.slice(1, 3).find(f => /^([a-z0-9.]+\/)?v\d/.test(f));
      return `${version.includes('/') ? version.split('/')[0] : ''}/${fields[0]}`;
    })
);
for (const virtual of [
  '/users',
  '/groups',
  `${AUTHN}/users`,
  `${AUTHN}/groups`,
  `${AUTHN}/uids`,
  `${AUTHN}/userextras`,
  `${AUTHN}/nodes`,
  `${CERTS}/signers`,
]) {
  clusterScoped.add(virtual);
}

// Which requests each rule of section 5 describes: [id, group, resources, verbs].
const REQUESTS = [];
const rule = (id, group, resources, verbs) => {
  for (const resource of words(resources)) {
    for (const verb of verbs) REQUESTS.push({ id, group, resource, verb });
  }
};
rule('R02', '', 'nodes/proxy', [...READ, ...WRITE, 'delete']);
rule('R03', '', 'users groups', ['impersonate']);
rule('R04', '', 'secrets', [...READ, 'update', 'patch', 'deletecollection']);
rule('R05', '', 'serviceaccounts/token', ['create']);
rule('R06', '', 'pods replicationcontrollers', WRITE);
rule('R06', 'apps', 'deployments statefulsets daemonsets replicasets', WRITE);
rule('R06', 'batch', 'cronjobs', WRITE);
rule('R06', 'batch', 'jobs', ['create']);
rule('R07', '', 'pods/exec pods/attach', ['get', 'create']);
rule('R07', '', 'pods/ephemeralcontainers', ['update', 'patch']);
rule('R08', '', 'serviceaccounts', ['impersonate']);
rule('R08', AUTHN, 'uids userextras/scopes userextras/other', ['impersonate']);
rule('R09', RBAC, 'roles clusterroles', ['bind']);
rule('R10', RBAC, 'roles clusterroles', ['escalate']);
rule('R11', RBAC, 'roles clusterroles rolebindings clusterrolebindings', WRITE);
rule('R12', CERTS, 'certificatesigningrequests/approval', ['update', 'patch']);
rule('R13', '', 'persistentvolumes', ['create']);
rule(
  'R14',
  ADMISSION,
  'validatingwebhookconfigurations mutatingwebhookconfigurations validatingadmissionpolicies validatingadmissionpolicybindings mutatingadmissionpolicies mutatingadmissionpolicybindings',
  [...WRITE, ...DELETE]
);
rule('R16', '', 'namespaces persistentvolumes persistentvolumeclaims secrets', DELETE);
rule('R16', APIEXT, 'customresourcedefinitions', DELETE);
rule('R18', '', 'namespaces', ['update', 'patch']);
rule('R19', '', 'pods/portforward pods/proxy services/proxy', ['get', 'create']);
rule('R20', '', 'configmaps', READ);
rule(
  'R23',
  AUTHZ,
  'selfsubjectaccessreviews selfsubjectrulesreviews subjectaccessreviews localsubjectaccessreviews',
  ['create']
);
rule('R23', AUTHN, 'selfsubjectreviews tokenreviews', ['create']);
rule('R25', CERTS, 'signers', ['approve']);
rule('R26', AUTHN, 'users groups uids userextras/scopes userextras/other', [
  'impersonate:user-info',
]);
rule('R26', AUTHN, 'serviceaccounts', ['impersonate:serviceaccount']);
rule('R26', AUTHN, 'nodes', ['impersonate:arbitrary-node', 'impersonate:associated-node']);
rule('R27', APIREG, 'apiservices', WRITE);
// Samples of what no row lists.
for (const [group, resource] of [
  ['', 'services'],
  ['', 'events'],
  ['', 'pods/log'],
  ['apps', 'controllerrevisions'],
  ['batch', 'jobs/status'],
  ['example.com', 'widgets'],
]) {
  rule('R22', group, resource, READ);
  rule('R21', group, resource, WRITE);
  rule('R17', group, resource, DELETE);
}
const RESIDUAL = new Set(['R17', 'R21', 'R22']);
const URLS = words('/metrics /logs/kubelet.log /debug/pprof /debugger /healthz /api/v1');

// A small repeatable random source.
let state = Number(seedArg);
const random = () => {
  state = (state + 0x6d2b79f5) | 0;
  let t = Math.imul(state ^ (state >>> 15), 1 | state);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};
const pick = list => list[Math.floor(random() * list.length)];
const some = (list, max) => [
  ...new Set(Array.from({ length: 1 + Math.floor(random() * max) }, () => pick(list))),
];

const GROUPS = ['', 'apps', 'batch', RBAC, AUTHN, AUTHZ, CERTS, ADMISSION, APIEXT, APIREG];
const byGroup = Object.fromEntries(
  [...GROUPS, 'example.com'].map(g => [
    g,
    [...new Set(REQUESTS.filter(r => r.group === g).map(r => r.resource))],
  ])
);
const EVERY_RESOURCE = [...new Set(Object.values(byGroup).flat())];
const ODD = words('* */proxy */status */scale pods/* userextras userextras/* namespaces/finalize');
const VERBS = [
  ...READ,
  ...WRITE,
  ...DELETE,
  ...words(
    '* * bind escalate approve impersonate impersonate:user-info impersonate:serviceaccount'
  ),
  ...words(
    'impersonate:arbitrary-node impersonate:* impersonate-on:user-info:list impersonate-on:*'
  ),
];
const NAMES = ['x', 'y', 'cluster-admin', 'system:masters', 'example.com/signer', ...CLIENT_SIGNER];

const randomRule = () => {
  if (random() < 0.07) {
    return {
      nonResourceURLs: some([...URLS, '*', '/logs/*', '/debug*', '/api/*', '/logs'], 2),
      verbs: some(['get', 'post', '*'], 2),
    };
  }
  const group = random() < 0.08 ? '*' : pick([...GROUPS, 'example.com']);
  const known = group === '*' ? EVERY_RESOURCE : byGroup[group];
  const resources = [
    ...new Set(
      some(words('a b c'), 3).map(() =>
        random() < 0.15 ? pick(ODD) : random() < 0.08 ? pick(EVERY_RESOURCE) : pick(known)
      )
    ),
  ];
  return {
    apiGroups: group !== '*' && random() < 0.05 ? [group, pick(GROUPS)] : [group],
    resources,
    verbs: some(VERBS, 3),
    ...(random() < 0.2 && { resourceNames: some(NAMES, 2) }),
  };
};
/** Near the combinations of section 5.5, which random rules rarely reach. */
const combination = () => {
  const r = (group, resources, verbs) => ({
    apiGroups: [group],
    resources: words(resources),
    verbs,
    ...(random() < 0.3 && { resourceNames: some(NAMES, 2) }),
  });
  return pick([
    () => [
      r(RBAC, pick(['clusterroles', 'roles']), ['bind']),
      r(RBAC, pick(['rolebindings', 'clusterrolebindings']), some(WRITE, 2)),
    ],
    () => [
      r(RBAC, pick(['clusterroles', 'roles']), ['escalate']),
      r(RBAC, pick(['clusterroles', 'roles']), some(WRITE, 2)),
    ],
    () => [
      r(CERTS, 'certificatesigningrequests', ['create']),
      r(CERTS, 'certificatesigningrequests/approval', some(['update', 'patch', 'get'], 2)),
      r(CERTS, 'signers', ['approve']),
    ],
  ])();
};

const cases = Array.from({ length: Number(count) }, (_, i) => ({
  name: `${LABEL}-${Date.now()}-${i}`,
  namespaced: random() < 0.35,
  rules: random() < 0.15 ? combination() : Array.from(some(words('a b c'), 3), randomRule),
}));
// A RoleBinding may only refer to a ClusterRole, whose URL rules it cannot grant.

const server = kubectl(['version', '-o', 'json']);
const objects = cases.flatMap(({ name, namespaced, rules }) => [
  {
    apiVersion: `${RBAC}/v1`,
    kind: 'ClusterRole',
    metadata: { name, labels: { [LABEL]: 'true' } },
    rules,
  },
  {
    apiVersion: `${RBAC}/v1`,
    kind: namespaced ? 'RoleBinding' : 'ClusterRoleBinding',
    metadata: { name, labels: { [LABEL]: 'true' }, ...(namespaced && { namespace: NS }) },
    roleRef: { apiGroup: RBAC, kind: 'ClusterRole', name },
    subjects: [{ apiGroup: RBAC, kind: 'User', name }],
  },
]);

let proxy;
const problems = [];
let asked = 0;
try {
  kubectl(['create', 'namespace', NS]);
  kubectl(
    ['create', '-f', '-'],
    JSON.stringify({ apiVersion: 'v1', kind: 'List', items: objects })
  );
  await new Promise(done => setTimeout(done, 5000));

  proxy = spawn('kubectl', ['--kubeconfig', config, 'proxy', '--port=0']);
  const port = await new Promise((done, fail) => {
    proxy.stdout.on('data', d => done(String(d).match(/:(\d+)/)[1]));
    proxy.on('error', fail);
  });
  const url = `http://127.0.0.1:${port}/apis/${AUTHZ}/v1/subjectaccessreviews`;

  const allowed = async spec => {
    asked++;
    const response = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ apiVersion: `${AUTHZ}/v1`, kind: 'SubjectAccessReview', spec }),
    });
    if (!response.ok) throw new Error(`${response.status} ${await response.text()}`);
    return (await response.json()).status.allowed;
  };

  for (const { name: user, namespaced, rules } of cases) {
    const cache = new Map();
    const named = [...new Set(rules.flatMap(r => r.resourceNames ?? []))];

    /** May the user make this request, on an object of this name (none for create or list)? */
    const may = (group, resource, verb, name) => {
      const key = [group, resource, verb, name].join(' ');
      if (!cache.has(key)) {
        const [base, subresource] = resource.split('/');
        const ownNamespace =
          group === '' &&
          base === 'namespaces' &&
          ['get', 'update', 'patch', 'delete'].includes(verb);
        // S2: what namespace the server puts on such a request.
        const inNamespace =
          !clusterScoped.has(`${group}/${base}`) ||
          (namespaced && (ownNamespace || (base === 'clusterroles' && verb === 'bind')));
        cache.set(
          key,
          allowed({
            user,
            resourceAttributes: {
              group,
              resource: base,
              subresource,
              verb,
              name: namespaced && ownNamespace ? name && NS : name,
              namespace: inNamespace ? NS : '',
            },
          })
        );
      }
      return cache.get(key);
    };
    /** Whether any name, or none, is permitted, as a real request could carry it. */
    const any = async (group, resource, verb, names = [undefined, 'other', ...named]) => {
      // Creating or deleting a collection of a top-level resource names no object.
      const nameless =
        !resource.includes('/') && (verb === 'create' || verb === 'deletecollection');
      const tried = nameless ? [undefined] : names;
      return (await Promise.all(tried.map(n => may(group, resource, verb, n)))).some(Boolean);
    };
    const anyOf = async checks => (await Promise.all(checks)).some(Boolean);

    // R26 takes any extra key, and R28 any resource, so also ask about those the role names.
    // R28 counts only for a verb written out: the rules leave a "*" verb to R15.
    const own = [];
    for (const { apiGroups = [], resources = [], verbs = [] } of rules) {
      for (const resource of resources) {
        // M3: no request has a subresource literally called '*'.
        if (resource.endsWith('/*')) continue;
        if (resource.startsWith('*/') || resource.startsWith('userextras/')) {
          const key = resource.split('/')[1];
          if (key !== '*') {
            const extra = { group: AUTHN, resource: `userextras/${key}` };
            own.push({ id: 'R26', ...extra, verb: 'impersonate:user-info' });
            own.push({ id: 'R08', ...extra, verb: 'impersonate' });
          }
        }
        for (const verb of verbs.filter(v => /^impersonate-on:[a-z-]+:[a-z]+$/.test(v))) {
          for (const group of apiGroups) {
            own.push({
              id: 'R28',
              group: group === '*' ? 'example.com' : group,
              resource: resource.replace(/^\*/, 'widgets'),
              verb,
            });
          }
        }
      }
    }
    const permitted = new Map();
    await Promise.all(
      [...REQUESTS, ...own].map(async r => {
        if (await any(r.group, r.resource, r.verb)) {
          permitted.set(r.id, `${r.verb} ${r.group}/${r.resource}`);
        }
      })
    );
    if (!namespaced) {
      const written = rules.flatMap(r => r.nonResourceURLs ?? []).map(u => u.replace('*', 'x'));
      for (const path of new Set([...URLS, ...written.filter(u => u.startsWith('/'))])) {
        for (const verb of ['get', 'post']) {
          const yes = await allowed({ user, nonResourceAttributes: { path, verb } });
          if (yes) permitted.set('R24', `${verb} ${path}`);
        }
      }
    }
    // R01: even a request nobody has thought of.
    const full = await may('zz.example', 'zz', 'zz', 'zz');
    if (full) permitted.set('R01', 'anything');

    // Section 5.5.
    const rb = (resource, verbs, names) => verbs.map(v => any(RBAC, resource, v, names));
    const c1 =
      (await any(RBAC, 'clusterroles', 'bind', ['cluster-admin'])) &&
      (await anyOf([
        ...rb('rolebindings', ['create'], [undefined]),
        ...rb('clusterrolebindings', ['create'], [undefined]),
        ...rb('clusterrolebindings', ['update', 'patch'], ['cluster-admin']),
      ]));
    if (c1) permitted.set('C1', 'bind cluster-admin and write a binding');
    for (const kind of ['roles', 'clusterroles']) {
      for (const n of ['other', ...named]) {
        if (
          (await may(RBAC, kind, 'escalate', n)) &&
          (await anyOf(rb(kind, ['update', 'patch'], [n])))
        ) {
          permitted.set('C2', `escalate and write ${kind} ${n}`);
        }
      }
    }
    const c3 =
      (await any(CERTS, 'certificatesigningrequests', 'create', [undefined])) &&
      (await anyOf(
        ['update', 'patch'].map(v => any(CERTS, 'certificatesigningrequests/approval', v))
      )) &&
      (await any(CERTS, 'signers', 'approve', CLIENT_SIGNER));
    if (c3) permitted.set('C3', 'create, approve and sign a client certificate');

    // Section 8: every request above, without a name and with each name the role could care about.
    const index = indexRoles([{ kind: 'ClusterRole', name: user, rules }]);
    const binding = {
      kind: namespaced ? 'RoleBinding' : 'ClusterRoleBinding',
      name: user,
      ...(namespaced && { namespace: NS }),
      roleRef: { kind: 'ClusterRole', name: user },
      subjects: [{ kind: 'User', name: user }],
    };
    const lists = query =>
      whoCan([binding], index, query).entries.some(entry => entry.name === user);
    const check = async (query, expected, request) => {
      if (lists(query) !== (await expected)) {
        const kind = lists(query) ? 'unfounded' : 'missed';
        problems.push({ kind, id: 'who-can', request, scope: binding.kind, rules });
      }
    };
    const targets = new Map(
      [...REQUESTS, ...own].map(r => [`${r.verb} ${r.group}/${r.resource}`, r])
    );
    for (const [request, { group, resource, verb }] of targets) {
      const query = { group, resource, verb, ...(namespaced && { namespace: NS }) };
      await check(query, any(group, resource, verb), request);
      // A named create would be asked about an object that does not exist yet.
      if (!resource.includes('/') && (verb === 'create' || verb === 'deletecollection')) continue;
      // Through a RoleBinding, the only Namespace object is its own.
      const ownNamespace = namespaced && group === '' && /^namespaces(\/|$)/.test(resource);
      for (const name of ownNamespace ? [NS] : ['other', ...named]) {
        await check(
          { ...query, name },
          may(group, resource, verb, name),
          `${request} named ${name}`
        );
      }
    }

    const scope = namespaced ? 'namespace' : 'cluster';
    const reported = new Set(analyzeRules(rules, scope).map(f => f.id));
    const where = { scope, rules };
    for (const [id, request] of permitted) {
      // R01 stands for every row and combination.
      if (!reported.has(id) && !(reported.has('R01') && id !== 'R01')) {
        problems.push({ kind: 'missed', id, request, ...where });
      }
    }
    for (const id of reported) {
      // R15 is about how a rule is written, and the residual requests are only samples.
      if (id !== 'R15' && !RESIDUAL.has(id) && !permitted.has(id)) {
        problems.push({ kind: 'unfounded', id, ...where });
      }
    }
  }
} finally {
  proxy?.kill();
  kubectl(['delete', 'clusterrole,clusterrolebinding', '-l', LABEL, '--wait=false']);
  kubectl(['delete', 'namespace', NS, '--wait=false']);
}

const groups = new Map();
for (const p of problems) {
  const key = `${p.kind} ${p.id}`;
  groups.set(key, [...(groups.get(key) ?? []), p]);
}
for (const [key, list] of [...groups].sort()) {
  const smallest = list.sort((a, b) => JSON.stringify(a).length - JSON.stringify(b).length)[0];
  console.log(`${key}: ${list.length}, e.g. ${smallest.scope} ${smallest.request ?? ''}`);
  console.log(`    ${JSON.stringify(smallest.rules)}`);
}
console.log(
  `\nKubernetes ${JSON.parse(server).serverVersion.gitVersion}, seed ${seedArg}: ` +
    `${cases.length} roles, ${asked} requests, ${problems.length} disagreement(s)`
);
process.exit(problems.length ? 1 : 0);
