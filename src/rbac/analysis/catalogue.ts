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

// The tables of docs/security-analysis-rules.md as data. Change the document first.

import type { PolicyRule, RuleId, SecurityLevel } from '../types';

/** 'same' keeps the level when the PolicyRule has resourceNames. */
type Named = SecurityLevel | 'same';

export interface Permission {
  group: string;
  resources: string[];
  /** '*' here means any verb. */
  verbs: string[];
  named: Named;
  /** Names that keep the level although `named` would lower it. */
  keepIfNamed?: string[];
}

export interface Row {
  id: RuleId;
  level: SecurityLevel;
  permissions: Permission[];
}

const RBAC = 'rbac.authorization.k8s.io';
const AUTHN = 'authentication.k8s.io';
const AUTHZ = 'authorization.k8s.io';
const CERTS = 'certificates.k8s.io';

const on = (
  group: string,
  resources: string,
  verbs: string,
  named: Named = 'same',
  keepIfNamed?: string[]
): Permission => ({
  group,
  resources: resources.split(' '),
  verbs: verbs.split(' '),
  named,
  keepIfNamed,
});

const row = (id: RuleId, level: SecurityLevel, ...permissions: Permission[]): Row => ({
  id,
  level,
  permissions,
});

const READ = 'get list watch';
const WRITE = 'create update patch';
const DELETE = 'delete deletecollection';

/** The rows of section 5 that name what they match. The others are logic in analyze.ts. */
export const ROWS: Row[] = [
  row('R02', 'critical-destructive', on('', 'nodes/proxy', `${READ} ${WRITE} delete`)),
  row(
    'R03',
    'critical-destructive',
    on('', 'users', 'impersonate', 'high'),
    // Only the group has special rights.
    on('', 'groups', 'impersonate', 'high', ['system:masters'])
  ),
  row('R04', 'critical-sensitive', on('', 'secrets', `${READ} update patch deletecollection`)),
  row('R05', 'critical-sensitive', on('', 'serviceaccounts/token', 'create')),
  row(
    'R06',
    'high',
    on('', 'pods replicationcontrollers', WRITE),
    on('apps', 'deployments statefulsets daemonsets replicasets', WRITE),
    on('batch', 'jobs', 'create'),
    on('batch', 'cronjobs', WRITE)
  ),
  row(
    'R07',
    'high',
    on('', 'pods/exec pods/attach', 'get create', 'medium'),
    on('', 'pods/ephemeralcontainers', 'update patch', 'medium')
  ),
  row(
    'R08',
    'high',
    on('', 'serviceaccounts', 'impersonate'),
    on(AUTHN, 'uids userextras/*', 'impersonate')
  ),
  row(
    'R09',
    'high',
    on(RBAC, 'roles', 'bind', 'medium'),
    on(RBAC, 'clusterroles', 'bind', 'medium', ['cluster-admin'])
  ),
  row('R10', 'high', on(RBAC, 'roles clusterroles', 'escalate', 'medium')),
  row(
    'R11',
    'high',
    on(RBAC, 'roles clusterroles rolebindings clusterrolebindings', WRITE, 'medium')
  ),
  row('R12', 'high', on(CERTS, 'certificatesigningrequests/approval', 'update patch')),
  row('R13', 'high', on('', 'persistentvolumes', 'create', 'medium')),
  row(
    'R14',
    'high',
    on(
      'admissionregistration.k8s.io',
      'validatingwebhookconfigurations mutatingwebhookconfigurations validatingadmissionpolicies validatingadmissionpolicybindings mutatingadmissionpolicies mutatingadmissionpolicybindings',
      `${WRITE} ${DELETE}`,
      'medium'
    )
  ),
  row(
    'R16',
    'critical-destructive',
    on('', 'secrets', DELETE),
    on('', 'namespaces persistentvolumes persistentvolumeclaims', DELETE, 'medium'),
    on('apiextensions.k8s.io', 'customresourcedefinitions', DELETE, 'medium')
  ),
  row('R18', 'medium', on('', 'namespaces', 'update patch')),
  row('R19', 'medium', on('', 'pods/portforward pods/proxy services/proxy', 'get create')),
  row('R20', 'medium', on('', 'configmaps', READ)),
  row(
    'R23',
    'low',
    on(
      AUTHZ,
      'selfsubjectaccessreviews selfsubjectrulesreviews subjectaccessreviews localsubjectaccessreviews',
      'create'
    ),
    on(AUTHN, 'selfsubjectreviews tokenreviews', 'create')
  ),
  row('R25', 'high', on(CERTS, 'signers', 'approve')),
  row(
    'R26',
    'high',
    on(AUTHN, 'users groups uids userextras/*', 'impersonate:user-info'),
    on(AUTHN, 'serviceaccounts', 'impersonate:serviceaccount'),
    on(AUTHN, 'nodes', 'impersonate:arbitrary-node impersonate:associated-node')
  ),
  row('R27', 'high', on('apiregistration.k8s.io', 'apiservices', WRITE)),
];

/** S5: built-in cluster-scoped resources. Anything else, custom resources too, is namespaced. */
const CLUSTER_SCOPED: Record<string, string> = {
  '': 'namespaces nodes persistentvolumes users groups componentstatuses',
  [RBAC]: 'clusterroles clusterrolebindings',
  'storage.k8s.io': 'storageclasses volumeattachments csidrivers csinodes volumeattributesclasses',
  'admissionregistration.k8s.io':
    'validatingwebhookconfigurations mutatingwebhookconfigurations validatingadmissionpolicies validatingadmissionpolicybindings mutatingadmissionpolicies mutatingadmissionpolicybindings',
  'apiextensions.k8s.io': 'customresourcedefinitions',
  'apiregistration.k8s.io': 'apiservices',
  [CERTS]: 'certificatesigningrequests signers clustertrustbundles',
  'scheduling.k8s.io': 'priorityclasses',
  'node.k8s.io': 'runtimeclasses',
  'networking.k8s.io': 'ingressclasses ipaddresses servicecidrs',
  'storagemigration.k8s.io': 'storageversionmigrations',
  'internal.apiserver.k8s.io': 'storageversions',
  'flowcontrol.apiserver.k8s.io': 'flowschemas prioritylevelconfigurations',
  'resource.k8s.io': 'deviceclasses resourceslices devicetaintrules resourcepoolstatusrequests',
  [AUTHZ]: 'selfsubjectaccessreviews selfsubjectrulesreviews subjectaccessreviews',
  [AUTHN]: 'tokenreviews selfsubjectreviews uids userextras users groups nodes',
};

/** S5. */
export const isClusterScoped = (group: string, resource: string): boolean =>
  !!CLUSTER_SCOPED[group]?.split(' ').includes(resource.split('/')[0]);

/** S2: what of a resource still takes effect through a RoleBinding. */
export function effectiveInNamespace(group: string, resource: string, verb: string): boolean {
  if (!isClusterScoped(group, resource)) return true;
  if (group === '' && /^namespaces(\/(status|finalize))?$/.test(resource)) {
    return ['get', 'watch', 'update', 'patch', 'delete'].includes(verb);
  }
  return group === RBAC && resource === 'clusterroles' && verb === 'bind';
}

/** M1. */
export const verbMatches = (ruleVerb: string, verb: string): boolean =>
  ruleVerb === '*' || verb === '*' || ruleVerb === verb;

const MODE = 'user-info|serviceaccount|arbitrary-node|associated-node';
/** Constrained impersonation verbs. Written with a '*' or an unknown mode, they grant nothing. */
export const IMPERSONATION = /^impersonate(-on)?:/;
/** R28: the verb an "impersonate-on:<mode>:<verb>" allows. */
export const impersonatedVerb = (verb: string): string | undefined =>
  new RegExp(`^impersonate-on:(?:${MODE}):([^*]+)$`).exec(verb)?.[1];

/** M2. */
export const groupMatches = (ruleGroup: string, group: string): boolean =>
  ruleGroup === '*' || ruleGroup === group;

/** M3: RBAC has no "<resource>/*", so a rule written that way grants nothing. */
export const grantsNothing = (ruleResource: string) => ruleResource.endsWith('/*');

/** M3, with the document's 'resource/*' shorthand on the pattern side. */
export function resourceMatches(ruleResource: string, resource: string): boolean {
  if (grantsNothing(ruleResource)) return false;
  if (ruleResource === '*' || ruleResource === resource) return true;
  const [base, sub] = resource.split('/');
  if (sub === '*') {
    return ruleResource.startsWith(`${base}/`) || ruleResource.startsWith('*/');
  }
  return !!sub && ruleResource === `*/${sub}`;
}

export const isNamed = (rule: PolicyRule): boolean => !!rule.resourceNames?.length;

/** M4: resourceNames never grants these on a top-level resource. */
export const namesExclude = (rule: PolicyRule, resource: string, verb: string): boolean =>
  isNamed(rule) && !resource.includes('/') && (verb === 'create' || verb === 'deletecollection');
