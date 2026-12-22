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

import { K8s, useTranslation } from '@kinvolk/headlamp-plugin/lib';
import { summarizeBindingRisk } from '../../rbac/analysis/bindingRisk';
import { indexRoles, resolveRoleRef, RoleIndex } from '../../rbac/graph/roleRef';
import { BindingObject, RoleObject, toBinding, toIndexedRole } from '../rbacObjects';
import RiskBadge from './RiskBadge';

// Table sorting runs outside React, so it reads the roles the cells last loaded.
let latestIndex: RoleIndex = new Map();

export function bindingRisk(object: BindingObject, index: RoleIndex = latestIndex) {
  const binding = toBinding(object);
  const role = resolveRoleRef(binding, index);
  return { risk: summarizeBindingRisk(binding, role), roleMissing: !role };
}

export default function BindingRiskCell({ binding }: { binding: BindingObject }) {
  const { t } = useTranslation();
  const roles = K8s.ResourceClasses.Role.useList();
  const clusterRoles = K8s.ResourceClasses.ClusterRole.useList();
  // A forbidden or failed list has errors and no items; that is not "still loading".
  if ([roles, clusterRoles].some(list => !list.items && !list.errors?.length)) return <>…</>;

  const all = [...(roles.items ?? []), ...(clusterRoles.items ?? [])] as unknown as RoleObject[];
  latestIndex = indexRoles(all.map(toIndexedRole));
  const { risk, roleMissing } = bindingRisk(binding, latestIndex);
  return (
    <RiskBadge
      risk={risk}
      note={
        roleMissing
          ? t('Role not found or not readable, so only the binding was checked')
          : undefined
      }
    />
  );
}
