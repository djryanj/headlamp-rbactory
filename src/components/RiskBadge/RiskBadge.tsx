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
import { Tooltip } from '@mui/material';
import type { Rating } from '../../rbac/types';
import LevelChip from './LevelChip';
import { useRiskText } from './useRiskText';

export interface RiskBadgeProps {
  rating: Rating;
  /** What could not be read, when the rating is incomplete. */
  note?: string;
  /** Where the rating applies, such as "cluster-wide" (S4). */
  scope?: string;
}

/** The rating of a role, binding or principal, with its findings in a tooltip. */
export default function RiskBadge({ rating, note, scope }: RiskBadgeProps) {
  const { t } = useTranslation();
  const { rules } = useRiskText();
  const { level, findings, complete } = rating;
  const lines = findings.map(f => `${f.id} ${rules[f.id][0]}`);
  if (scope) lines.unshift(t('Rated {{scope}}', { scope }));
  // E5.
  if (complete && !findings.length) lines.push(t('Not every risk is checked'));
  if (!complete) {
    lines.push(note ?? t('Not everything could be read, so this rating may be too low'));
  }

  return (
    <Tooltip
      title={
        <ul style={{ margin: 0, paddingLeft: '1.2em' }}>
          {lines.map(line => (
            <li key={line}>{line}</li>
          ))}
        </ul>
      }
    >
      <LevelChip level={level} incomplete={!complete} tabIndex={0} />
    </Tooltip>
  );
}
