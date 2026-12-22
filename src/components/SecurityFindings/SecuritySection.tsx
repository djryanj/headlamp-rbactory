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
import { analyzeRole, assessBinding, highestLevel } from '../../rbac/analysis/analyze';
import { getLevelPriority } from '../../rbac/analysis/severity';
import type { Principal } from '../../rbac/graph/principals';
import { resolveRoleRef } from '../../rbac/graph/roleRef';
import { BindingObject, RoleObject, toBinding } from '../rbacObjects';
import { useRiskText } from '../RiskBadge/useRiskText';
import { useRoleIndex } from '../useRoleIndex';
import FindingList from './FindingList';

/** E5. */
function Empty() {
  const { t } = useTranslation();
  return (
    <Typography variant="body2">
      {t('No findings (this does not mean safe, because not every risk is checked)')}
    </Typography>
  );
}

function RoleFindings({ role }: { role: RoleObject }) {
  const { t } = useTranslation();
  const { scope } = useRiskText();
  const findings = analyzeRole(role);
  if (!findings.length) return <Empty />;
  // S3 and S4: where the role can be bound decides what it was rated by.
  const where =
    role.kind === 'ClusterRole'
      ? t('as bound cluster-wide')
      : scope(role.metadata?.namespace ?? '');
  return (
    <FindingList label={t('From its rules, {{scope}}', { scope: where })} findings={findings} />
  );
}

function BindingFindings({ binding: object }: { binding: BindingObject }) {
  const { t } = useTranslation();
  const { scope } = useRiskText();
  const roles = useRoleIndex();
  if (!roles) return <>…</>;

  const binding = toBinding(object);
  const role = resolveRoleRef(binding, roles.index);
  if (!role && roles.isPending(binding.cluster)) return <>…</>;
  const { subjectFindings, roleFindings } = assessBinding(binding, role);
  const where = scope(binding.kind === 'ClusterRoleBinding' ? undefined : binding.namespace);

  return (
    <>
      {!role && (
        <Alert severity="warning">
          {t('Role not found or not readable ({{role}}), so only the binding was checked', {
            role: `${binding.roleRef?.kind} ${binding.roleRef?.name}`,
          })}
        </Alert>
      )}
      {subjectFindings.length > 0 && (
        <FindingList
          label={t('From this binding, {{scope}}', { scope: where })}
          findings={subjectFindings}
        />
      )}
      {role && roleFindings.length > 0 && (
        <FindingList
          label={t('From {{kind}} {{name}}, {{scope}}', {
            kind: role.kind,
            name: role.name,
            scope: where,
          })}
          findings={roleFindings}
        />
      )}
      {role && !subjectFindings.length && !roleFindings.length && <Empty />}
    </>
  );
}

type Grant = Principal['grants'][number];

/** E4: the roles that could not be read, with the bindings that refer to them. */
export function useMissingRoles() {
  const { t } = useTranslation();
  return (grants: Grant[]) =>
    grants
      .filter(g => !g.role)
      .map(g =>
        t('{{kind}} {{name}} by binding {{binding}}', {
          kind: g.binding.roleRef?.kind ?? '',
          name: g.binding.roleRef?.name ?? '',
          binding: g.binding.name,
        })
      )
      .join(', ');
}

/** Findings per grant, so that every role, binding and scope that contributes is named. */
export function PrincipalFindings({ principal }: { principal: Principal }) {
  const { t } = useTranslation();
  const { scope } = useRiskText();
  const missingRoles = useMissingRoles();
  const { grants, ownFindings, combinations, rating } = principal;
  // The grant that decides the rating comes first.
  const rank = (g: Grant) => getLevelPriority(highestLevel(g.findings));
  const found = grants.filter(g => g.findings.length).sort((a, b) => rank(b) - rank(a));
  const missing = missingRoles(grants);
  // B04 rates the group by itself; the others depend on what the group is given.
  const superuser = ownFindings.filter(f => f.id === 'B04');
  const covered = ownFindings.filter(f => f.id !== 'B04');

  return (
    <>
      {!rating.complete && (
        <Alert severity="warning">
          {missing
            ? t('Could not read {{roles}}, so this rating may be too low', { roles: missing })
            : t('Not everything could be read, so this rating may be too low')}
        </Alert>
      )}
      {superuser.length > 0 && (
        <FindingList
          label={t('From the group itself, not from any role or binding')}
          findings={superuser}
        />
      )}
      {covered.length > 0 && (
        <FindingList label={t('Because of who this covers')} findings={covered} />
      )}
      {combinations.map(({ namespace, findings, sources }) => (
        <FindingList
          key={namespace ?? ''}
          label={t('Combined permissions, {{scope}}, from {{sources}}', {
            scope: scope(namespace),
            sources: sources
              .map(g =>
                t('{{kind}} {{name}} by binding {{binding}}', {
                  kind: g.role!.kind,
                  name: g.role!.name,
                  binding: g.binding.name,
                })
              )
              .join(', '),
          })}
          findings={findings}
        />
      ))}
      {found.map(({ binding, role, via, namespace, findings }) => {
        const values = {
          kind: role!.kind,
          name: role!.name,
          binding: binding.name,
          scope: scope(namespace),
        };
        return (
          <FindingList
            key={[binding.kind, binding.namespace, binding.name, via].join('/')}
            label={
              via
                ? t(
                    'From {{kind}} {{name}}, by binding {{binding}}, {{scope}}, through group {{group}}',
                    {
                      ...values,
                      group: via,
                    }
                  )
                : t('From {{kind}} {{name}}, by binding {{binding}}, {{scope}}', values)
            }
            findings={findings}
          />
        );
      })}
      {rating.complete && !ownFindings.length && !found.length && !combinations.length && <Empty />}
    </>
  );
}

/** A details view section for Roles, ClusterRoles and their bindings. */
export default function SecuritySection({ resource }: { resource: any }) {
  const { t } = useTranslation();
  const kind: string | undefined = resource?.kind;
  let content;
  if (kind === 'Role' || kind === 'ClusterRole') {
    content = <RoleFindings role={resource} />;
  } else if (kind === 'RoleBinding' || kind === 'ClusterRoleBinding') {
    content = <BindingFindings binding={resource} />;
  } else {
    return null;
  }
  return <SectionBox title={t('Security findings')}>{content}</SectionBox>;
}
