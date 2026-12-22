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

import { Tooltip } from '@mui/material';
import type { Risk } from '../../rbac/types';
import LevelChip from './LevelChip';
import { useRiskText } from './useRiskText';

export interface RiskBadgeProps {
  risk: Risk;
  /** Why the rating may be too low, when something could not be read. */
  note?: string;
}

/** The highest risk level of a role, binding or principal, with its findings in a tooltip. */
export default function RiskBadge({ risk, note }: RiskBadgeProps) {
  const { titles } = useRiskText();
  const unknown = !!note && !risk.issues.length;
  const lines = risk.issues.map(issue => titles[issue.details.type]);
  if (note) lines.push(note);

  const chip = (
    <LevelChip level={risk.level} unknown={unknown} tabIndex={lines.length ? 0 : undefined} />
  );
  if (!lines.length) return chip;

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
      {chip}
    </Tooltip>
  );
}
