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

import { K8s } from '@kinvolk/headlamp-plugin/lib';
import { indexRoles, RoleIndex } from '../rbac/graph/roleRef';
import { RoleObject, toIndexedRole } from './rbacObjects';
import { useListState } from './useListState';

export interface Roles {
  index: RoleIndex;
  /** Whether roles of this cluster may still arrive. */
  isPending: (cluster?: string) => boolean;
}

/** Every Role and ClusterRole that can be read, or null while nothing has arrived. */
export function useRoleIndex(): Roles | null {
  const roles = K8s.ResourceClasses.Role.useList();
  const clusterRoles = K8s.ResourceClasses.ClusterRole.useList();
  const states = [useListState(roles), useListState(clusterRoles)];
  const lists = [roles, clusterRoles];
  // A forbidden or failed list has errors and no items; that is not "still loading".
  if (lists.some(list => !list.items && !list.errors?.length)) return null;
  const pending = new Set(states.flatMap(state => [...state.pending]));
  const all = lists.flatMap(list => list.items ?? []) as unknown as RoleObject[];
  return {
    index: indexRoles(all.map(toIndexedRole)),
    isPending: cluster => pending.has(undefined) || pending.has(cluster),
  };
}
