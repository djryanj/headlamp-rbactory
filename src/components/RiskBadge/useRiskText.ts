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
import type { IssueDetails, SecurityLevel } from '../../rbac/types';
import { LEVEL_LABELS } from './levelLabels';

/** Translated names of levels and findings. Literal t() calls so that extraction finds them. */
export function useRiskText() {
  const { t } = useTranslation();
  const levels: Record<SecurityLevel, string> = {
    'critical-destructive': t('Critical (destructive)') || LEVEL_LABELS['critical-destructive'],
    'critical-sensitive': t('Critical (sensitive)') || LEVEL_LABELS['critical-sensitive'],
    high: t('High') || LEVEL_LABELS.high,
    medium: t('Medium') || LEVEL_LABELS.medium,
    low: t('Low') || LEVEL_LABELS.low,
    safe: t('No findings') || LEVEL_LABELS.safe,
  };
  const titles: Record<IssueDetails['type'], string> = {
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
  return { levels, titles, unknownLabel: t('Unknown') };
}
