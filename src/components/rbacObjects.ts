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

// Headlamp RBAC objects, reduced to what the pure logic reads.

import type { IndexedRole } from '../rbac/graph/roleRef';
import type { BindingLike, PolicyRule } from '../rbac/types';

interface ObjectBase {
  kind: string;
  cluster?: string;
  metadata: { name: string; namespace?: string };
}
export type RoleObject = ObjectBase & { rules?: PolicyRule[] };
export type BindingObject = ObjectBase & BindingLike & { kind: string };

export const toIndexedRole = (role: RoleObject): IndexedRole => ({
  kind: role.kind,
  cluster: role.cluster,
  namespace: role.metadata.namespace,
  name: role.metadata.name,
  rules: role.rules,
});

export const toBinding = ({ kind, cluster, metadata, roleRef, subjects }: BindingObject) => ({
  kind,
  cluster,
  namespace: metadata.namespace,
  name: metadata.name,
  roleRef,
  subjects,
});
