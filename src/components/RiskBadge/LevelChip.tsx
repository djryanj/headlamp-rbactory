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

import { Chip, ChipProps } from '@mui/material';
import React from 'react';
import type { SecurityLevel } from '../../rbac/types';
import { useRiskText } from './useRiskText';

const LEVEL_COLORS: Record<SecurityLevel, ChipProps['color']> = {
  'critical-destructive': 'error',
  'critical-sensitive': 'error',
  high: 'warning',
  medium: 'info',
  low: 'default',
  safe: 'default',
};

export interface LevelChipProps extends Omit<ChipProps, 'color' | 'label'> {
  level: SecurityLevel;
  /** Something could not be read, so the level may be too low (B07, P5). */
  incomplete?: boolean;
}

/** A severity level. Passes other props on, so that a Tooltip can wrap it. */
const LevelChip = React.forwardRef<HTMLDivElement, LevelChipProps>(function LevelChip(
  { level, incomplete, ...props },
  ref
) {
  const { levels, unknownLabel, atLeast } = useRiskText();
  // Without any finding there is no level to show.
  const unknown = incomplete && level === 'safe';
  return (
    <Chip
      {...props}
      ref={ref}
      size="small"
      color={LEVEL_COLORS[level]}
      // E5: "No findings" is neutral, and looks different from Low.
      variant={level === 'safe' ? 'outlined' : 'filled'}
      // MUI's own text colour on the info fill is below WCAG AA.
      sx={level === 'medium' ? { bgcolor: 'info.light', color: 'common.black' } : undefined}
      label={unknown ? unknownLabel : incomplete ? atLeast(level) : levels[level]}
    />
  );
});

export default LevelChip;
