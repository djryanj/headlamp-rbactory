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

// S5 against what an API server reports, rather than against our own memory of it.

import { describe, expect, it } from 'vitest';
import { effectiveInNamespace } from './catalogue';
import served from './testdata/apiResources';

const split = (entry: string) => entry.split('/') as [group: string, resource: string];

describe('S5 cluster-scoped resources', () => {
  // S2: a RoleBinding reaches its own Namespace object.
  const clusterScoped = served.clusterScoped.filter(e => e !== '/namespaces').map(split);

  it.each(clusterScoped)('knows "%s" %s is out of reach of a RoleBinding', (group, resource) => {
    expect(effectiveInNamespace(group, resource, 'delete')).toBe(false);
  });

  it('drops no namespaced resource', () => {
    const dropped = served.namespaced
      .map(split)
      .filter(([group, resource]) => !effectiveInNamespace(group, resource, 'delete'));
    expect(dropped).toEqual([]);
  });
});
