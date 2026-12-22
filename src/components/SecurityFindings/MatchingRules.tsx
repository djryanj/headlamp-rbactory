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
import {
  Box,
  Button,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
} from '@mui/material';
import React from 'react';
import type { PolicyRule } from '../../rbac/types';

/** The rules behind a finding, shown on request. */
export default function MatchingRules({ rules }: { rules: PolicyRule[] }) {
  const { t } = useTranslation();
  const [open, setOpen] = React.useState(false);
  const id = React.useId();
  const join = (values: string[] | undefined) => values?.join(', ') ?? '';
  const hasUrls = rules.some(rule => rule.nonResourceURLs?.length);

  return (
    <Box>
      <Button
        size="small"
        aria-expanded={open}
        aria-controls={open ? id : undefined}
        onClick={() => setOpen(!open)}
      >
        {open
          ? t('Hide matching rules')
          : t('Show matching rules ({{rules}})', { rules: String(rules.length) })}
      </Button>
      {open && (
        <TableContainer id={id}>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>{t('API Groups')}</TableCell>
                <TableCell>{t('Resources')}</TableCell>
                <TableCell>{t('Resource Names')}</TableCell>
                {hasUrls && <TableCell>{t('Non-resource URLs')}</TableCell>}
                <TableCell>{t('Verbs')}</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {rules.map((rule, i) => (
                <TableRow key={i}>
                  {/* The core API group is the empty string. */}
                  <TableCell>{join(rule.apiGroups?.map(g => g || 'core'))}</TableCell>
                  <TableCell>{join(rule.resources)}</TableCell>
                  <TableCell>{join(rule.resourceNames)}</TableCell>
                  {hasUrls && <TableCell>{join(rule.nonResourceURLs)}</TableCell>}
                  <TableCell>{join(rule.verbs)}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      )}
    </Box>
  );
}
