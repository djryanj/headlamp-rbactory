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

import type { ReportText } from '../text';

const echo = <T extends string>(keys: string) =>
  Object.fromEntries(keys.split(' ').map(k => [k, k])) as Record<T, string>;

/** English enough for the tests; the views supply the real words. */
export const testText: ReportText = {
  title: { access: 'Access report', sensitive: 'Sensitive access report' },
  incomplete: 'This report may be incomplete',
  limits: ['Shows who can act, not who has'],
  headings: echo('question gaps limits summary answers evidence'),
  labels: echo(
    'resource group verb namespace name clusters generated version cluster subject kind subjectNamespace verbs level rules grantedBy binding role scope names policyRules complete record note'
  ),
  yes: 'yes',
  no: 'no',
  any: 'any',
  core: 'core',
  nobody: 'Nobody',
  groupItself: 'The group itself',
  clusterWide: 'cluster-wide',
  inNamespace: ns => `in namespace ${ns}`,
  unresolved: binding => `Role not available for ${binding}`,
  onlyFor: names => `only for ${names}`,
  levels: echo('critical-destructive critical-sensitive high medium low safe'),
  atLeast: level => `at least ${level}`,
  rules: new Proxy({} as ReportText['rules'], {
    get: (_, id) => [`Title of ${String(id)}`, `Reason of ${String(id)}`],
  }),
};
