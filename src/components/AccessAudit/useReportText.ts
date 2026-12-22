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
import type { ReportText } from '../../rbac/report/text';
import { useRiskText } from '../RiskBadge/useRiskText';

/** The words of a report, translated. */
export function useReportText(): ReportText {
  const { t } = useTranslation();
  const { levels, rules, atLeast, scope } = useRiskText();

  return {
    title: {
      access: t('RBAC access report'),
      sensitive: t('RBAC sensitive access report'),
    },
    incomplete: t('This report may be incomplete, because not everything could be read'),
    limits: [
      t('It reads RBAC only, so other authorizers and admission control may change the answer'),
      t('It does not know who is in a group'),
      t('It shows who can act, not who has'),
    ],
    headings: {
      question: t('Question'),
      gaps: t('What could not be read'),
      limits: t('What this report does not cover'),
      summary: t('Who holds sensitive permissions'),
      answers: t('Who can access it'),
      evidence: t('PolicyRules behind the answers'),
    },
    labels: {
      resource: t('Resource'),
      group: t('API group'),
      verb: t('Verb'),
      namespace: t('Namespace'),
      name: t('Name'),
      clusters: t('Clusters'),
      generated: t('Generated'),
      version: t('Plugin version'),
      cluster: t('Cluster'),
      subject: t('Subject'),
      kind: t('Kind'),
      subjectNamespace: t('Subject namespace'),
      verbs: t('Verbs'),
      level: t('Risk'),
      rules: t('Rules'),
      grantedBy: t('Granted by'),
      binding: t('Binding'),
      role: t('Role'),
      scope: t('Scope'),
      names: t('Limited to names'),
      policyRules: t('PolicyRules'),
      complete: t('Complete'),
      record: t('Record'),
      note: t('Note'),
    },
    yes: t('Yes'),
    no: t('No'),
    any: t('Any'),
    core: t('core'),
    nobody: t('Nobody'),
    groupItself: t('The group itself'),
    clusterWide: scope(undefined),
    inNamespace: namespace => scope(namespace),
    unresolved: binding =>
      t('The role of binding {{binding}} is not available, so it is not counted', { binding }),
    onlyFor: names => t('Only for {{names}}', { names }),
    levels,
    atLeast,
    rules,
  };
}
