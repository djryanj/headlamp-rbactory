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

// Joining bindings to their roles (the start of parity row L15).

import type { BindingLike, RoleLike } from '../types';

export interface IndexedRole extends RoleLike {
  kind: string;
  cluster?: string;
  namespace?: string;
  name: string;
}

export type RoleIndex = Map<string, IndexedRole>;

const key = (cluster = '', namespace = '', name = '') => JSON.stringify([cluster, namespace, name]);

export function indexRoles(roles: IndexedRole[]): RoleIndex {
  return new Map(
    roles.map(r => [key(r.cluster, r.kind === 'ClusterRole' ? '' : r.namespace, r.name), r])
  );
}

/** The role a binding refers to, if it is in the index. */
export function resolveRoleRef(
  binding: BindingLike & { cluster?: string; namespace?: string },
  index: RoleIndex
): IndexedRole | undefined {
  if (!binding.roleRef?.name) return undefined;
  const namespace = binding.roleRef.kind === 'ClusterRole' ? '' : binding.namespace;
  return index.get(key(binding.cluster, namespace, binding.roleRef.name));
}
