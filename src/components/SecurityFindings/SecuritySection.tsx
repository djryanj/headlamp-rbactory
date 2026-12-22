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
import { analyzeRole, assessBinding } from '../../rbac/analysis/analyze';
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
  const index = useRoleIndex();
  if (!index) return <>…</>;

  const binding = toBinding(object);
  const role = resolveRoleRef(binding, index);
  const { subjectFindings, roleFindings } = assessBinding(binding, role);
  const where = scope(binding.kind === 'ClusterRoleBinding' ? undefined : binding.namespace);

  return (
    <>
      {!role && (
        <Alert severity="warning">
          {t('Role not found or not readable, so only the binding was checked')}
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

/** Findings per grant, so that every role, binding and scope that contributes is named. */
export function PrincipalFindings({ principal }: { principal: Principal }) {
  const { t } = useTranslation();
  const { scope } = useRiskText();
  const { grants, ownFindings, combinations, rating } = principal;
  const found = grants.filter(g => g.findings.length);

  return (
    <>
      {!rating.complete && (
        <Alert severity="warning">
          {t('Not everything could be read, so this rating may be too low')}
        </Alert>
      )}
      {ownFindings.length > 0 && (
        <FindingList
          label={t('From the group itself, not from any role or binding')}
          findings={ownFindings}
        />
      )}
      {combinations.map(({ namespace, findings }) => (
        <FindingList
          key={namespace ?? ''}
          label={t('Combined permissions, {{scope}}', { scope: scope(namespace) })}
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
