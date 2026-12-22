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
import { Chip, ChipProps, Tooltip } from '@mui/material';
import type { Risk, SecurityLevel } from '../../rbac/types';
import { LEVEL_LABELS } from './levelLabels';

const LEVEL_COLORS: Record<SecurityLevel, ChipProps['color']> = {
  'critical-destructive': 'error',
  'critical-sensitive': 'error',
  high: 'warning',
  medium: 'info',
  low: 'default',
  safe: 'success',
};

export interface RiskBadgeProps {
  risk: Risk;
  /** The role behind a binding could not be read, so the rating may be too low. */
  roleMissing?: boolean;
}

/** The highest risk level of a role or binding, with its findings in a tooltip. */
export default function RiskBadge({ risk, roleMissing }: RiskBadgeProps) {
  const { t } = useTranslation();
  // Literal t() calls so that string extraction finds them.
  const labels: Record<SecurityLevel, string> = {
    'critical-destructive': t('Critical (destructive)'),
    'critical-sensitive': t('Critical (sensitive)'),
    high: t('High'),
    medium: t('Medium'),
    low: t('Low'),
    safe: t('No findings'),
  };
  const titles = {
    'wildcard-all': t('Cluster Admin Equivalent'),
    'wildcard-verbs': t('Wildcard Verbs'),
    'wildcard-resources': t('Wildcard Resources'),
    'sensitive-resources': t('Sensitive Resource Access'),
    'destructive-verbs': t('Destructive Permissions'),
    'rbac-modification': t('Privilege Escalation Risk'),
    'cluster-scope': t('Cluster-Wide Scope'),
    'cluster-admin-binding': t('Cluster Admin Binding'),
    'cluster-binding': t('Cluster-Wide Binding'),
    'wildcard-subject': t('Wildcard Subject'),
    'authenticated-group': t('All Authenticated Users'),
    'unauthenticated-group': t('Unauthenticated Access'),
  };
  const unknown = roleMissing && !risk.issues.length;
  const lines = risk.issues.map(issue => titles[issue.details.type]);
  if (roleMissing) lines.push(t('Role not found or not readable, so only the binding was checked'));

  const chip = (
    <Chip
      size="small"
      color={unknown ? 'default' : LEVEL_COLORS[risk.level]}
      // MUI's own text colour on the info fill is below WCAG AA.
      sx={risk.level === 'medium' ? { bgcolor: 'info.light', color: 'common.black' } : undefined}
      label={unknown ? t('Unknown') : labels[risk.level] || LEVEL_LABELS[risk.level]}
      tabIndex={lines.length ? 0 : undefined}
    />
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
