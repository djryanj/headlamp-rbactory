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
//   - missed: a permitted request whose rule (docs/security-analysis-rules.md) is not reported, or
//     is reported without covering that resource and verb;
//   - unfounded: a reported rule for which no request is permitted.
// Each case is a user, group or ServiceAccount with one or two bindings, and the findings checked
// are those of its principal (section 7). It also checks "who can" (section 8): that the subject
// is listed exactly when the server permits a request, with those verbs and their rules. And the
// sensitive-access report (section 12): each permitted request is in the part of its rule, and
// nothing listed is refused.
// Levels are not compared.
// REQUESTS below restates the rules as requests. It is written from the document, not from
// src/rbac/analysis/catalogue.ts, so that the two can disagree.
//
// It creates RBAC objects, so it only runs against a kind cluster made for it:
//   node hack/compare-rules.mjs <kubeconfig> [number of cases] [seed]

import { execFileSync, spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';

const [config, count = '200', seedArg = '1'] = process.argv.slice(2);
if (!config) throw new Error('usage: node hack/compare-rules.mjs <kubeconfig> [cases] [seed]');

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
    contents: ['graph/principals', 'graph/whoCan', 'graph/roleRef', 'report/report']
      .map(module => `export * from './src/rbac/${module}';`)
      .join(''),
    resolveDir: '.',
  },
  outfile: join(out, 'analyze.mjs'),
  bundle: true,
  format: 'esm',
  logLevel: 'warning',
});
const { listPrincipals, indexRoles, whoCan, sensitiveReport } = await import(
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

/**
 * A subject with its roles and bindings. Half the cases spread the rules over two roles, and half
 * of those bound by a RoleBinding use Roles, which cannot hold URL rules.
 */
function makeCase(i) {
  const name = `${LABEL}-${Date.now()}-${i}`;
  const namespaced = random() < 0.35;
  const rules = random() < 0.15 ? combination() : Array.from(some(words('a b c'), 3), randomRule);
  const kind = pick(['User', 'User', 'Group', 'ServiceAccount']);
  const subject = { kind, name, ...(kind === 'ServiceAccount' && { namespace: NS }) };
  // What a SubjectAccessReview must say to be this subject.
  const who = {
    User: { user: name },
    Group: { user: `${name}-member`, groups: [name] },
    ServiceAccount: { user: `system:serviceaccount:${NS}:${name}` },
  }[kind];
  const half = Math.ceil(rules.length / 2);
  const parts =
    rules.length > 1 && random() < 0.5 ? [rules.slice(0, half), rules.slice(half)] : [rules];
  const roles = parts.map((part, n) => ({
    kind:
      namespaced && random() < 0.5 && !part.some(r => r.nonResourceURLs) ? 'Role' : 'ClusterRole',
    name: `${name}-${n}`,
    ...(namespaced && { namespace: NS }),
    rules: part,
  }));
  const bindings = roles.map(role => ({
    kind: namespaced ? 'RoleBinding' : 'ClusterRoleBinding',
    name: role.name,
    ...(namespaced && { namespace: NS }),
    roleRef: { kind: role.kind, name: role.name },
    subjects: [subject],
  }));
  return { name, namespaced, rules, subject, who, roles, bindings };
}
const cases = Array.from({ length: Number(count) }, (_, i) => makeCase(i));

const server = kubectl(['version', '-o', 'json']);
const metadata = ({ name, namespace }) => ({
  name,
  labels: { [LABEL]: 'true' },
  ...(namespace && { namespace }),
});
const objects = cases.flatMap(({ roles, bindings }) => [
  ...roles.map(role => ({
    apiVersion: `${RBAC}/v1`,
    kind: role.kind,
    metadata: metadata(role.kind === 'Role' ? role : { name: role.name }),
    rules: role.rules,
  })),
  ...bindings.map(b => ({
    apiVersion: `${RBAC}/v1`,
    kind: b.kind,
    metadata: metadata(b),
    roleRef: { apiGroup: RBAC, ...b.roleRef },
    subjects: b.subjects.map(sub =>
      sub.kind === 'ServiceAccount' ? sub : { apiGroup: RBAC, ...sub }
    ),
  })),
]);

/** Whether a finding's permission, a resource or "*" with its verbs, covers this request. */
const covers = (findings, id, resource, verb) =>
  findings.some(
    f =>
      f.id === id &&
      Object.entries(f.permissions).some(
        ([key, verbs]) =>
          (key === '*' ||
            key === resource ||
            (key.startsWith('*/') && resource.endsWith(key.slice(1)))) &&
          (verbs.includes('*') || verbs.includes(verb))
      )
  );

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

  // The server throttles a client that asks too much at once.
  let free = 32;
  const waiting = [];
  const allowed = async spec => {
    asked++;
    if (free) free--;
    else await new Promise(next => waiting.push(next));
    try {
      for (let attempt = 1; ; attempt++) {
        const response = await fetch(url, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            apiVersion: `${AUTHZ}/v1`,
            kind: 'SubjectAccessReview',
            spec,
          }),
        });
        if (response.ok) return (await response.json()).status.allowed;
        if (response.status !== 429 || attempt === 10) {
          throw new Error(`${response.status} ${await response.text()}`);
        }
        await new Promise(done => setTimeout(done, 200 * attempt));
      }
    } finally {
      const next = waiting.shift();
      if (next) next();
      else free++;
    }
  };

  for (const { namespaced, rules, subject, who, roles, bindings } of cases) {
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
          ['get', 'watch', 'update', 'patch', 'delete'].includes(verb);
        // S2: what namespace the server puts on such a request.
        const inNamespace =
          !clusterScoped.has(`${group}/${base}`) ||
          (namespaced && (ownNamespace || (base === 'clusterroles' && verb === 'bind')));
        cache.set(
          key,
          allowed({
            ...who,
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
    /** Each permitted request of a rule, to be found among that rule's permissions. */
    const requests = [];
    await Promise.all(
      [...REQUESTS, ...own].map(async r => {
        if (await any(r.group, r.resource, r.verb)) {
          permitted.set(r.id, `${r.verb} ${r.group}/${r.resource}`);
          requests.push(r);
        }
      })
    );
    if (!namespaced) {
      const written = rules.flatMap(r => r.nonResourceURLs ?? []).map(u => u.replace('*', 'x'));
      for (const path of new Set([...URLS, ...written.filter(u => u.startsWith('/'))])) {
        for (const verb of ['get', 'post']) {
          const yes = await allowed({ ...who, nonResourceAttributes: { path, verb } });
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
        // D7: a binding of any name may be one that grants cluster-admin.
        ...rb('clusterrolebindings', ['update', 'patch']),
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

    // R15: a request on a resource, or with a verb, that nobody has thought of.
    const wildcard = [];
    const written = [...new Set(rules.flatMap(r => r.resources ?? []))];
    const concrete = [
      ...new Set([
        ...EVERY_RESOURCE,
        ...written
          .filter(r => !r.endsWith('/*'))
          .map(r => r.replace(/^\*$/, 'zz').replace(/^\*\//, 'zz/')),
      ]),
    ];
    const verbsAsked = [
      ...READ,
      ...WRITE,
      ...DELETE,
      ...words('bind escalate approve impersonate zz'),
    ];
    for (const group of [...GROUPS, 'example.com', 'zz.example']) {
      for (const verb of verbsAsked) wildcard.push(any(group, 'zz', verb));
      for (const resource of concrete) wildcard.push(any(group, resource, 'zz'));
    }
    if (await anyOf(wildcard)) permitted.set('R15', 'a resource or verb nobody has thought of');

    // Section 7: the findings of the principal, from all its bindings.
    const index = indexRoles(roles);
    const principal = listPrincipals(bindings, index).find(
      p => p.kind === subject.kind && p.name === subject.name
    );
    const findings = [...principal.grants, ...principal.combinations].flatMap(g => g.findings);
    const reported = new Set(findings.map(f => f.id));
    const scope = namespaced ? 'namespace' : 'cluster';
    const where = { scope, rules };
    const problem = (kind, id, request) => problems.push({ kind, id, request, ...where });
    // R01 stands for every row and combination.
    const full1 = reported.has('R01');
    for (const [id, request] of permitted) {
      if (!reported.has(id) && !(full1 && id !== 'R01')) problem('missed', id, request);
    }
    for (const { id, group, resource, verb } of requests) {
      if (!full1 && reported.has(id) && !covers(findings, id, resource, verb)) {
        problem('uncovered', id, `${verb} ${group}/${resource}`);
      }
    }
    for (const id of reported) {
      // The residual requests are only samples.
      if (!RESIDUAL.has(id) && !permitted.has(id)) problem('unfounded', id);
    }

    // Section 8. Asked about what the rules name, and a few things they may not.
    const definite = rules
      .flatMap(r => r.verbs ?? [])
      .filter(v => /^impersonate-on:[a-z-]+:[a-z]+$/.test(v));
    const targets = new Map();
    const add = (group, resource, verb) => {
      const key = `${group}/${resource}`;
      if (!targets.has(key)) {
        const base = [...READ, ...WRITE, ...DELETE, ...words('bind escalate approve impersonate')];
        targets.set(key, { group, resource, verbs: new Set([...base, ...definite]) });
      }
      if (verb) targets.get(key).verbs.add(verb);
    };
    for (const { apiGroups = [], resources = [] } of rules) {
      for (const group of apiGroups) {
        for (const resource of resources) {
          const known = resource === '*' || resource.includes('*/') ? undefined : resource;
          if (known && !known.endsWith('/*')) add(group === '*' ? pick(GROUPS) : group, known);
          else
            for (let n = 0; n < 3; n++) add(group === '*' ? pick(GROUPS) : group, pick(concrete));
        }
      }
    }
    for (let n = 0; n < 2; n++) add(pick(GROUPS), pick(EVERY_RESOURCE));
    for (const r of [...REQUESTS, ...own]) {
      if (targets.has(`${r.group}/${r.resource}`)) add(r.group, r.resource, r.verb);
    }

    const entryFor = query =>
      whoCan(bindings, index, query).entries.find(
        e => e.kind === subject.kind && e.name === subject.name
      );
    for (const [target, { group, resource, verbs }] of targets) {
      const asked = [...verbs];
      const yes = await Promise.all(asked.map(verb => any(group, resource, verb)));
      const clusterWide = clusterScoped.has(`${group}/${resource.split('/')[0]}`);
      // No namespace, the binding's own, and one that no RoleBinding is in.
      for (const namespace of [undefined, NS, 'elsewhere']) {
        const there = !namespaced || namespace !== 'elsewhere' || clusterWide;
        const entry = entryFor({ group, resource, ...(namespace && { namespace }) });
        const at = `${target} in ${namespace ?? 'any namespace'}`;
        const listed = there && yes.some(Boolean);
        if (!!entry !== listed) {
          problem(entry ? 'unfounded' : 'missed', 'who-can', at);
        }
        if (!entry || !listed) continue;
        /** W3: a "*" limited to names does not include create or deletecollection. */
        const shows = verb =>
          entry.verbs.includes(verb) ||
          entry.grants.some(
            g =>
              g.verbs.includes('*') &&
              !(g.names && !resource.includes('/') && ['create', 'deletecollection'].includes(verb))
          );
        const found = entry.grants.flatMap(g => g.findings);
        for (const [n, verb] of asked.entries()) {
          if (shows(verb) !== yes[n]) {
            problem(yes[n] ? 'missed' : 'unfounded', 'who-can verb', `${verb} ${at}`);
          }
        }
        for (const extra of entry.verbs) {
          if (extra !== '*' && !asked.includes(extra)) {
            problem('unfounded', 'who-can verb', `${extra} ${at}`);
          }
        }
        for (const r of requests) {
          if (r.group !== group || r.resource !== resource) continue;
          if (!covers(found, r.id, resource, r.verb)) {
            problem('uncovered', 'who-can', `${r.id} ${r.verb} ${at}`);
          }
        }
      }
      // With a verb, and with each name the rules could care about.
      for (const [n, verb] of asked.entries()) {
        const query = { group, resource, verb, ...(namespaced && { namespace: NS }) };
        const check = async (name, expected) => {
          const entry = entryFor({ ...query, ...(name && { name }) });
          if (!!entry !== (await expected)) {
            const request = `${verb} ${target} named ${name}`;
            problem(entry ? 'unfounded' : 'missed', 'who-can', request);
          }
        };
        await check(undefined, yes[n]);
        // A named create would be asked about an object that does not exist yet.
        if (!resource.includes('/') && (verb === 'create' || verb === 'deletecollection')) continue;
        // Through a RoleBinding, the only Namespace object is its own.
        const ownNamespace = namespaced && group === '' && /^namespaces(\/|$)/.test(resource);
        for (const name of ownNamespace ? [NS] : ['other', ...named]) {
          await check(name, may(group, resource, verb, name));
        }
      }
    }

    // Section 12, X6.
    const source = { index, bindings, clusters: [], isListed: () => true, gaps: [] };
    const { parts } = sensitiveReport(source, {}, { generated: '', version: '' });
    const asKubectl = (group, resource) => (group ? `${resource}.${group}` : resource);
    const rowsOf = part =>
      part.rows.filter(row => row.kind === subject.kind && row.name === subject.name);
    for (const { id, group, resource, verb } of requests) {
      const part = parts.find(p => p.id === id);
      if (!part) continue;
      // Extra keys are asked about one at a time and reported together.
      const as = asKubectl(group, resource.replace(/^userextras\/.*/, 'userextras/*'));
      if (!rowsOf(part).some(row => row.resource === as && row.verbs.includes(verb))) {
        problem('missed', 'report', `${id} ${verb} ${as}`);
      }
    }
    for (const part of parts) {
      for (const row of rowsOf(part)) {
        const [resource, ...groups] = row.resource.split('.');
        if (resource === 'userextras/*') continue;
        for (const verb of row.verbs) {
          if (!(await any(groups.join('.'), resource, verb))) {
            problem('unfounded', 'report', `${part.id} ${verb} ${row.resource}`);
          }
        }
      }
    }
  }
} finally {
  proxy?.kill();
  kubectl(['delete', 'clusterrole,clusterrolebinding', '-l', LABEL, '--wait=false']);
  // Roles and RoleBindings go with the namespace.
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
    `${cases.length} cases, ${asked} requests, ${problems.length} disagreement(s)`
);
process.exit(problems.length ? 1 : 0);
