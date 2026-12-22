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
import { analyzeRoleSecurity } from '../../rbac/analysis/roleAnalysis';
import FindingList from './FindingList';

export default {
  title: 'rbactory/FindingList',
  component: FindingList,
} as Meta<typeof FindingList>;

export const RiskyRole: StoryFn = () => (
  <FindingList
    label="From its rules"
    issues={analyzeRoleSecurity({
      kind: 'ClusterRole',
      rules: [
        { apiGroups: [''], resources: ['secrets'], verbs: ['get', 'list'] },
        { apiGroups: ['apps'], resources: ['deployments'], verbs: ['delete'] },
      ],
    })}
  />
);
