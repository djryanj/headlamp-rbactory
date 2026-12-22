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

import { useTranslation } from '@kinvolk/headlamp-plugin/lib';
import { assessBinding } from '../../rbac/analysis/analyze';
import { resolveRoleRef, RoleIndex } from '../../rbac/graph/roleRef';
import { BindingObject, toBinding } from '../rbacObjects';
import { useRoleIndex } from '../useRoleIndex';
import RiskBadge from './RiskBadge';
import { useRiskText } from './useRiskText';

// Table sorting runs outside React, so it reads the roles the cells last loaded.
let latestIndex: RoleIndex = new Map();

export function bindingRating(object: BindingObject, index: RoleIndex = latestIndex) {
  const binding = toBinding(object);
  return assessBinding(binding, resolveRoleRef(binding, index)).rating;
}

export default function BindingRiskCell({ binding }: { binding: BindingObject }) {
  const { t } = useTranslation();
  const { scope } = useRiskText();
  const roles = useRoleIndex();
  if (!roles) return <>…</>;
  const { index, isPending } = roles;
  latestIndex = index;
  // A role that has not arrived yet is not a missing role.
  if (!resolveRoleRef(toBinding(binding), index) && isPending(binding.cluster)) return <>…</>;
  return (
    <RiskBadge
      rating={bindingRating(binding, index)}
      scope={scope(binding.kind === 'ClusterRoleBinding' ? undefined : binding.metadata.namespace)}
      note={t('Role not found or not readable ({{role}}), so only the binding was checked', {
        role: `${binding.roleRef?.kind} ${binding.roleRef?.name}`,
      })}
    />
  );
}
