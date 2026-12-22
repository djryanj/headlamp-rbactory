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

import { summarizeRoleRisk } from '../../rbac/analysis/roleRisk';
import { getLevelPriority } from '../../rbac/analysis/severity';
import type { PolicyRule, SecurityLevel } from '../../rbac/types';
import BindingRiskCell, { BindingObject, bindingRisk } from './BindingRiskCell';
import { LEVEL_LABELS } from './levelLabels';
import RiskBadge from './RiskBadge';

const COLUMN_ID = 'rbactory-risk';

/** The part of a Headlamp Role or ClusterRole object the column reads. */
interface RoleObject {
  kind: string;
  rules?: PolicyRule[];
}

const riskOf = (role: RoleObject) => summarizeRoleRisk({ kind: role.kind, rules: role.rules });

const base = { id: COLUMN_ID, label: 'Risk', gridTemplate: 'auto' };

const byLevel =
  <T,>(levelOf: (item: T) => SecurityLevel) =>
  (a: T, b: T) =>
    getLevelPriority(levelOf(a)) - getLevelPriority(levelOf(b));

/** By Headlamp table id. */
const COLUMNS: Record<string, object> = {
  // Lists both Roles and ClusterRoles.
  'headlamp-roles': {
    ...base,
    getValue: (role: RoleObject) => LEVEL_LABELS[riskOf(role).level],
    sort: byLevel((role: RoleObject) => riskOf(role).level),
    render: (role: RoleObject) => <RiskBadge risk={riskOf(role)} />,
  },
  // Lists both RoleBindings and ClusterRoleBindings.
  'headlamp-rolebindings': {
    ...base,
    // The table caches filter values, which would be wrong until the roles have loaded.
    disableFiltering: true,
    getValue: (binding: BindingObject) => LEVEL_LABELS[bindingRisk(binding).risk.level],
    sort: byLevel((binding: BindingObject) => bindingRisk(binding).risk.level),
    render: (binding: BindingObject) => <BindingRiskCell binding={binding} />,
  },
};

/** Table columns processor: adds the risk column before the age column. */
export function addRiskColumn<C>({ id, columns }: { id: string; columns: C[] }): C[] {
  const column = COLUMNS[id];
  if (!column) return columns;
  const result = columns.filter(c => (c as { id?: string }).id !== COLUMN_ID);
  const age = result.findIndex(c => c === 'age');
  result.splice(age === -1 ? result.length : age, 0, column as C);
  return result;
}
