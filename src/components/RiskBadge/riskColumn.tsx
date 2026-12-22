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
import { rateRole } from '../../rbac/analysis/analyze';
import { getLevelPriority } from '../../rbac/analysis/severity';
import type { Rating } from '../../rbac/types';
import { BindingObject, isBuiltIn, RoleObject } from '../rbacObjects';
import BindingRiskCell, { bindingRating } from './BindingRiskCell';
import { LEVEL_LABELS } from './levelLabels';
import RiskBadge from './RiskBadge';
import { useRiskText } from './useRiskText';

const RISK_ID = 'rbactory-risk';
const ORIGIN_ID = 'rbactory-origin';

// Sorting asks for the same rating many times. An updated object is a new key.
const ratings = new WeakMap<RoleObject, Rating>();
function riskOf(role: RoleObject): Rating {
  let rating = ratings.get(role);
  if (!rating) {
    rating = rateRole({ kind: role.kind, rules: role.rules });
    ratings.set(role, rating);
  }
  return rating;
}

function RoleRiskCell({ role }: { role: RoleObject }) {
  const { t } = useTranslation();
  const { scope } = useRiskText();
  const where =
    role.kind === 'ClusterRole' ? t('as bound cluster-wide') : scope(role.metadata.namespace);
  return <RiskBadge rating={riskOf(role)} scope={where} />;
}

/** The text a rating sorts and filters by. */
export function ratingLabel({ level, complete }: Rating): string {
  if (complete) return LEVEL_LABELS[level];
  return level === 'safe' ? 'Unknown' : `At least ${LEVEL_LABELS[level]}`;
}

/** Unknown sorts above "No findings": it is not known to be harmless. */
export const ratingRank = ({ level, complete }: Rating) =>
  getLevelPriority(level) + (!complete && level === 'safe' ? 0.5 : 0);

const byRating =
  <T,>(rate: (item: T) => Rating) =>
  (a: T, b: T) =>
    ratingRank(rate(a)) - ratingRank(rate(b));

const risk = { id: RISK_ID, label: 'Risk', gridTemplate: 'auto' };

// F3: built-in objects can be filtered out, or shown alone.
const origin = {
  id: ORIGIN_ID,
  label: 'Origin',
  gridTemplate: 'auto',
  filterVariant: 'multi-select',
  getValue: (object: RoleObject | BindingObject) =>
    isBuiltIn(object.metadata) ? 'Built-in' : 'Custom',
};

/** By Headlamp table id. */
const COLUMNS: Record<string, object[]> = {
  // Lists both Roles and ClusterRoles.
  'headlamp-roles': [
    {
      ...risk,
      getValue: (role: RoleObject) => ratingLabel(riskOf(role)),
      sort: byRating(riskOf),
      render: (role: RoleObject) => <RoleRiskCell role={role} />,
    },
    origin,
  ],
  // Lists both RoleBindings and ClusterRoleBindings.
  'headlamp-rolebindings': [
    {
      ...risk,
      // The table caches filter values, which would be wrong until the roles have loaded.
      disableFiltering: true,
      getValue: (binding: BindingObject) => ratingLabel(bindingRating(binding)),
      sort: byRating((binding: BindingObject) => bindingRating(binding)),
      render: (binding: BindingObject) => <BindingRiskCell binding={binding} />,
    },
    origin,
  ],
};

/** Table columns processor: adds the risk and origin columns before the age column. */
export function addRiskColumns<C>({ id, columns }: { id: string; columns: C[] }): C[] {
  const added = COLUMNS[id];
  if (!added) return columns;
  const result = columns.filter(c => {
    const columnId = (c as { id?: string }).id;
    return columnId !== RISK_ID && columnId !== ORIGIN_ID;
  });
  const age = result.findIndex(c => c === 'age');
  result.splice(age === -1 ? result.length : age, 0, ...(added as C[]));
  return result;
}
