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
import { Box, Typography } from '@mui/material';
import { matchingRules } from '../../rbac/analysis/roleAnalysis';
import { sortIssuesBySeverity } from '../../rbac/analysis/severity';
import type { IssueDetails, RoleLike, SecurityIssue } from '../../rbac/types';
import LevelChip from '../RiskBadge/LevelChip';
import { useRiskText } from '../RiskBadge/useRiskText';
import MatchingRules from './MatchingRules';

/** What caused each finding, under a heading that names where the findings come from. */
export default function FindingList({
  label,
  issues,
  role,
}: {
  label: string;
  issues: SecurityIssue[];
  /** The role the findings come from, to show the rules behind them. */
  role?: RoleLike;
}) {
  const { t } = useTranslation();
  const { titles } = useRiskText();
  // The resource access findings have no explanation here because no view shows them yet.
  const reasons: Partial<Record<IssueDetails['type'], string>> = {
    'wildcard-all': t(
      'A rule allows every verb on every resource, the same power as cluster-admin'
    ),
    'wildcard-verbs': t('A rule uses * for verbs, allowing every action on these resources'),
    'wildcard-resources': t('A rule uses * for resources, so these verbs apply to every type'),
    'sensitive-resources': t(
      'These resources can hold credentials or configuration, or identify workloads'
    ),
    'destructive-verbs': t('These verbs permanently remove objects'),
    'rbac-modification': t('Changing RBAC objects can be used to gain more permissions'),
    'cluster-scope': t('A ClusterRole can be granted in every namespace'),
    'cluster-admin-binding': t('The role is cluster-admin, which has full control'),
    'cluster-binding': t('A ClusterRoleBinding applies in every namespace'),
    'wildcard-subject': t('A subject name contains *, which may match more than intended'),
    'authenticated-group': t('Everyone who can sign in to the cluster gets these permissions'),
    'unauthenticated-group': t('Anyone who can reach the API server gets these permissions'),
    'service-account': t('Workloads that use this account get its permissions'),
  };

  return (
    <Box sx={{ mb: 2 }}>
      <Typography variant="subtitle2" component="h3">
        {label}
      </Typography>
      <Box component="ul" aria-label={label} sx={{ listStyle: 'none', p: 0, m: 0 }}>
        {sortIssuesBySeverity(issues).map(({ severity, details }) => (
          <Box
            component="li"
            key={details.type}
            aria-label={titles[details.type]}
            sx={{ py: 1, borderTop: 1, borderColor: 'divider' }}
          >
            <Box sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 1 }}>
              <LevelChip level={severity} />
              <Typography variant="subtitle1" component="span">
                {titles[details.type]}
              </Typography>
            </Box>
            <Typography variant="body2">{reasons[details.type]}</Typography>
            {'namedOnly' in details && details.namedOnly && (
              <Typography variant="body2">
                {t('Limited to named objects, so it is rated lower (see the matching rules)')}
              </Typography>
            )}
            {'resourceVerbMap' in details && (
              <Box component="dl" sx={{ m: 0, mt: 0.5, fontFamily: 'monospace' }}>
                {Object.entries(details.resourceVerbMap).map(([resource, verbs]) => (
                  <Box key={resource} sx={{ display: 'flex', gap: 2 }}>
                    <Box component="dt" sx={{ minWidth: '12em', fontWeight: 'bold' }}>
                      {resource === '*' ? t('any resource (*)') : resource}
                    </Box>{' '}
                    <Box component="dd" sx={{ m: 0 }}>
                      {verbs.map(v => (v === '*' ? t('any verb (*)') : v)).join(', ')}
                    </Box>
                  </Box>
                ))}
              </Box>
            )}
            {'subjects' in details && (
              <Typography variant="body2" sx={{ fontFamily: 'monospace' }}>
                {details.subjects.join(', ')}
              </Typography>
            )}
            {role && 'affectedRules' in details && (
              <MatchingRules rules={matchingRules(details.type, role)} />
            )}
          </Box>
        ))}
      </Box>
    </Box>
  );
}
