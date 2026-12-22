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
import { Box, Button, Typography } from '@mui/material';
import { version } from '../../../package.json';
import type { AccessQuery } from '../../rbac/graph/whoCan';
import { toCsv } from '../../rbac/report/csv';
import { toMarkdown } from '../../rbac/report/markdown';
import { accessReport, Report, ReportSource, sensitiveReport } from '../../rbac/report/report';
import { download } from '../download';
import { useReportText } from './useReportText';

export interface ReportButtonsProps {
  source: ReportSource;
  /** The question on the page; null until a resource is entered. */
  query: AccessQuery | null;
  namespace?: string;
  disabled?: boolean;
}

const FORMATS = [
  { label: 'Markdown', extension: 'md', type: 'text/markdown', write: toMarkdown },
  { label: 'CSV', extension: 'csv', type: 'text/csv', write: toCsv },
];

/** Downloads of the two reports of section 12 of the rules. */
export default function ReportButtons({ source, query, namespace, disabled }: ReportButtonsProps) {
  const { t } = useTranslation();
  const text = useReportText();

  const save = (name: string, make: (generated: string) => Report, format: (typeof FORMATS)[0]) => {
    const generated = new Date().toISOString();
    const file = `${name.replace(/[^a-z0-9.-]+/gi, '-')}-${generated.slice(0, 10)}`;
    download(`${file}.${format.extension}`, format.write(make(generated), text), format.type);
  };

  return (
    <Box sx={{ my: 2 }}>
      <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
        {FORMATS.map(format => (
          <Button
            key={format.label}
            size="small"
            variant="outlined"
            disabled={disabled || !query}
            onClick={() =>
              save(
                `rbac-access-${query!.resource}`,
                generated => accessReport(source, query!, { generated, version }),
                format
              )
            }
          >
            {t('Access report ({{format}})', { format: format.label })}
          </Button>
        ))}
        {FORMATS.map(format => (
          <Button
            key={format.label}
            size="small"
            variant="outlined"
            disabled={disabled}
            onClick={() =>
              save(
                'rbac-sensitive-access',
                generated => sensitiveReport(source, { namespace }, { generated, version }),
                format
              )
            }
          >
            {t('Sensitive access report ({{format}})', { format: format.label })}
          </Button>
        ))}
      </Box>
      <Typography variant="caption" component="p">
        {t(
          'The access report answers the question above. The sensitive access report lists every high or critical permission, limited only by the namespace.'
        )}
      </Typography>
    </Box>
  );
}
