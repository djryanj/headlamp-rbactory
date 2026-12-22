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
  /** Why the rating may be too low, when something could not be read. */
  note?: string;
}

/** The highest risk level of a role, binding or principal, with its findings in a tooltip. */
export default function RiskBadge({ risk, note }: RiskBadgeProps) {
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
    'service-account': t('Service Account'),
    'public-resource-access': t('Public Resource Access'),
    'sensitive-resource-exposure': t('Sensitive Resource Exposure'),
    'unrestricted-delete-access': t('Unrestricted Delete Access'),
    'wildcard-resource-access': t('Wildcard Verb Access'),
    'excessive-access': t('Excessive Write Access'),
    'cluster-wide-resource-access': t('Cluster-Wide Access Dominance'),
  };
  const unknown = !!note && !risk.issues.length;
  const lines = risk.issues.map(issue => titles[issue.details.type]);
  if (note) lines.push(note);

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
