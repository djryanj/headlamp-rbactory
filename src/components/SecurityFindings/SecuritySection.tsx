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

// Explains a rating: the findings behind it, on role and binding details and for principals.

import { useTranslation } from '@kinvolk/headlamp-plugin/lib';
import { SectionBox } from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import { Alert, Typography } from '@mui/material';
import { analyzeBindingSecurity } from '../../rbac/analysis/bindingAnalysis';
import { analyzeRoleSecurity } from '../../rbac/analysis/roleAnalysis';
import type { Principal } from '../../rbac/graph/principals';
import { IndexedRole, resolveRoleRef } from '../../rbac/graph/roleRef';
import type { SecurityIssue } from '../../rbac/types';
import { BindingObject, RoleObject, toBinding } from '../rbacObjects';
import { useRoleIndex } from '../useRoleIndex';
import FindingList from './FindingList';

/** The role's findings; "cluster-wide" only counts when the grant can be cluster-wide. */
function roleIssues(role: RoleObject | IndexedRole, clusterWide: boolean): SecurityIssue[] {
  const issues = analyzeRoleSecurity(role);
  return clusterWide ? issues : issues.filter(i => i.details.type !== 'cluster-scope');
}

function Empty() {
  const { t } = useTranslation();
  return (
    <Typography variant="body2">
      {t('No findings (this check does not cover every risk, such as impersonation)')}
    </Typography>
  );
}

function BindingFindings({ binding: object }: { binding: BindingObject }) {
  const { t } = useTranslation();
  const index = useRoleIndex();
  if (!index) return <>…</>;

  const binding = toBinding(object);
  const role = resolveRoleRef(binding, index);
  const own = analyzeBindingSecurity(binding);
  const inherited = role ? roleIssues(role, binding.kind === 'ClusterRoleBinding') : [];

  return (
    <>
      {!role && (
        <Alert severity="warning">
          {t('Role not found or not readable, so only the binding was checked')}
        </Alert>
      )}
      {own.length > 0 && <FindingList label={t('From this binding')} issues={own} />}
      {role && inherited.length > 0 && (
        <FindingList
          label={t('From {{kind}} {{name}}', { kind: role.kind, name: role.name })}
          issues={inherited}
          role={role}
        />
      )}
      {role && !own.length && !inherited.length && <Empty />}
    </>
  );
}

/** Findings per role, so that every role that contributes is explained. */
export function PrincipalFindings({ principal }: { principal: Principal }) {
  const { t } = useTranslation();
  const groups = principal.roles
    .map(role => ({ role, issues: roleIssues(role, principal.clusterWideRoles.includes(role)) }))
    .filter(g => g.issues.length);
  if (!groups.length) return <Empty />;
  return (
    <>
      {groups.map(({ role, issues }) => (
        <FindingList
          key={`${role.kind}/${role.namespace}/${role.name}`}
          label={t('From {{kind}} {{name}}', {
            kind: role.kind,
            name: role.namespace ? `${role.namespace}/${role.name}` : role.name,
          })}
          issues={issues}
          role={role}
        />
      ))}
    </>
  );
}

/** A details view section for Roles, ClusterRoles and their bindings. */
export default function SecuritySection({ resource }: { resource: any }) {
  const { t } = useTranslation();
  const kind: string | undefined = resource?.kind;
  let content;
  if (kind === 'Role' || kind === 'ClusterRole') {
    const issues = roleIssues(resource, kind === 'ClusterRole');
    content = issues.length ? (
      <FindingList label={t('From its rules')} issues={issues} role={resource} />
    ) : (
      <Empty />
    );
  } else if (kind === 'RoleBinding' || kind === 'ClusterRoleBinding') {
    content = <BindingFindings binding={resource} />;
  } else {
    return null;
  }
  return <SectionBox title={t('Security findings')}>{content}</SectionBox>;
}
