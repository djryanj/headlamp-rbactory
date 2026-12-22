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

import type { Meta, StoryFn } from '@storybook/react';
import { rateRole } from '../../rbac/analysis/analyze';
import type { PolicyRule } from '../../rbac/types';
import RiskBadge from './RiskBadge';

export default {
  title: 'rbactory/RiskBadge',
  component: RiskBadge,
} as Meta<typeof RiskBadge>;

const story = (rules: PolicyRule[]) => {
  const Story: StoryFn = () => <RiskBadge rating={rateRole({ kind: 'ClusterRole', rules })} />;
  return Story;
};
const core = (resource: string, ...verbs: string[]) => ({
  apiGroups: [''],
  resources: [resource],
  verbs,
});

export const FullControl = story([{ apiGroups: ['*'], resources: ['*'], verbs: ['*'] }]);
export const SecretReader = story([core('secrets', 'get')]);
export const WildcardVerbs = story([core('pods', '*')]);
export const Reader = story([core('pods', 'get')]);
export const NoFindings = story([]);
export const Unknown: StoryFn = () => (
  <RiskBadge rating={{ level: 'safe', findings: [], complete: false }} />
);
