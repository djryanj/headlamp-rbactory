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
import type { Finding } from '../../rbac/types';
import LevelChip from '../RiskBadge/LevelChip';
import { useRiskText } from '../RiskBadge/useRiskText';
import MatchingRules from './MatchingRules';

/** What caused each finding (E1, E2), under a heading that names where they come from (E3). */
export default function FindingList({ label, findings }: { label: string; findings: Finding[] }) {
  const { t } = useTranslation();
  const { rules } = useRiskText();

  return (
    <Box sx={{ mb: 2 }}>
      <Typography variant="subtitle2" component="h3">
        {label}
      </Typography>
      <Box component="ul" aria-label={label} sx={{ listStyle: 'none', p: 0, m: 0 }}>
        {findings.map(finding => {
          const [title, reason] = rules[finding.id];
          const permissions = Object.entries(finding.permissions);
          // R24 lists URL paths, the others resources.
          const anything = finding.id === 'R24' ? t('any URL path (*)') : t('any resource (*)');
          return (
            <Box
              component="li"
              key={finding.id}
              aria-label={`${finding.id} ${title}`}
              sx={{ py: 1, borderTop: 1, borderColor: 'divider' }}
            >
              <Box sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 1 }}>
                <LevelChip level={finding.level} />
                <Typography variant="subtitle1" component="span">
                  {finding.id} · {title}
                </Typography>
              </Box>
              <Typography variant="body2">{reason}</Typography>
              {finding.namedOnly && (
                <Typography variant="body2">
                  {t('Limited to named objects, so it is rated lower (see the matching rules)')}
                </Typography>
              )}
              {permissions.length > 0 && (
                <Box component="dl" sx={{ m: 0, mt: 0.5, fontFamily: 'monospace' }}>
                  {permissions.map(([resource, verbs]) => (
                    <Box key={resource} sx={{ display: 'flex', gap: 2 }}>
                      <Box component="dt" sx={{ minWidth: '12em', fontWeight: 'bold' }}>
                        {resource === '*' ? anything : resource}
                      </Box>{' '}
                      <Box component="dd" sx={{ m: 0 }}>
                        {verbs.map(v => (v === '*' ? t('any verb (*)') : v)).join(', ')}
                      </Box>
                    </Box>
                  ))}
                </Box>
              )}
              {finding.subjects && (
                <Typography variant="body2" sx={{ fontFamily: 'monospace' }}>
                  {finding.subjects.join(', ')}
                </Typography>
              )}
              {finding.rules.length > 0 && <MatchingRules rules={finding.rules} />}
            </Box>
          );
        })}
      </Box>
    </Box>
  );
}
