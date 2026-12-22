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

import { K8s, useTranslation } from '@kinvolk/headlamp-plugin/lib';
import { Alert } from '@mui/material';
import React from 'react';
import type { PrincipalBinding } from '../rbac/graph/principals';
import { indexRoles, RoleIndex } from '../rbac/graph/roleRef';
import { BindingObject, RoleObject, toBinding, toIndexedRole } from './rbacObjects';
import { useListState } from './useListState';

export interface RbacData {
  index: RoleIndex;
  bindings: PrincipalBinding[];
  /** The selected clusters that have answered. */
  clusters: string[];
  /** Nothing to show yet. */
  loading: boolean;
  /** Whether every list of a cluster could be read. */
  isListed: (cluster?: string) => boolean;
  /** What is still loading or could not be read, in words. */
  gaps: string[];
  notices: React.ReactNode;
}

/** Every role and binding of the selected clusters, for the pages that join them. */
export function useRbacData(): RbacData {
  const { t } = useTranslation();
  const lists = {
    Roles: K8s.ResourceClasses.Role.useList(),
    ClusterRoles: K8s.ResourceClasses.ClusterRole.useList(),
    RoleBindings: K8s.ResourceClasses.RoleBinding.useList(),
    ClusterRoleBindings: K8s.ResourceClasses.ClusterRoleBinding.useList(),
  };
  const selected = K8s.useSelectedClusters();
  const items = (name: keyof typeof lists) => lists[name].items as unknown[] | null;
  const [roles, clusterRoles, roleBindings, clusterRoleBindings] = [
    items('Roles'),
    items('ClusterRoles'),
    items('RoleBindings'),
    items('ClusterRoleBindings'),
  ];

  const names = Object.keys(lists) as (keyof typeof lists)[];
  // Four fixed lists, so the hooks run in the same order every time.
  const byList = {
    Roles: useListState(lists.Roles),
    ClusterRoles: useListState(lists.ClusterRoles),
    RoleBindings: useListState(lists.RoleBindings),
    ClusterRoleBindings: useListState(lists.ClusterRoleBindings),
  };
  const states = names.map(name => ({ name, ...byList[name] }));
  const pending = [...new Set(states.flatMap(s => [...s.pending]))];
  const failed = [...new Set(states.flatMap(s => [...s.failed]))];
  // Show the clusters that have answered. A slow or hung one does not hold back the rest.
  const loading =
    pending.includes(undefined) || (pending.length > 0 && pending.length >= selected.length);
  const waiting = pending.join(', ');
  const refused = failed.join(', ');
  const unreadable = states
    .filter(s => s.failed.size)
    .map(s => s.name)
    .join(', ');
  const several = selected.length > 1;
  const selection = selected.join(',');
  // E6: with allowed namespaces set, Headlamp lists nothing outside them.
  const limits = selected.flatMap(c => {
    const namespaces = K8s.cluster.getAllowedNamespaces(c);
    return namespaces.length ? [{ cluster: c, namespaces }] : [];
  });
  const limited = limits.map(l => l.cluster).join(',');

  const data = React.useMemo(() => {
    const notReady = new Set(waiting.split(', '));
    const ready = <T extends { cluster?: string }>(list: unknown[] | null) =>
      ((list ?? []) as T[]).filter(o => !o.cluster || !notReady.has(o.cluster));
    const incomplete = new Set(refused.split(', '));
    return {
      index: indexRoles(
        ready<RoleObject>([...(roles ?? []), ...(clusterRoles ?? [])]).map(toIndexedRole)
      ),
      bindings: ready<BindingObject>([...(roleBindings ?? []), ...(clusterRoleBindings ?? [])]).map(
        toBinding
      ),
      clusters: selection.split(',').filter(c => c && !notReady.has(c)),
      // A failure that no cluster can be blamed for counts against all of them.
      isListed: (cluster?: string) =>
        !(cluster && limited.split(',').includes(cluster)) &&
        !(cluster && refused ? incomplete.has(cluster) : unreadable),
    };
  }, [
    roles,
    clusterRoles,
    roleBindings,
    clusterRoleBindings,
    waiting,
    refused,
    unreadable,
    selection,
    limited,
  ]);

  const stillLoading =
    !loading && waiting ? t('Still loading {{clusters}}', { clusters: waiting }) : '';
  const narrowed = limits.map(({ cluster, namespaces }) =>
    t(
      'In {{cluster}}, only the namespaces {{namespaces}} are read, so ratings there may be too low',
      {
        cluster,
        namespaces: namespaces.join(', '),
      }
    )
  );
  let notListed = '';
  if (unreadable) {
    notListed =
      several && refused
        ? t('Could not list {{kinds}} in {{clusters}}, so ratings there may be too low', {
            kinds: unreadable,
            clusters: refused,
          })
        : t('Could not list {{kinds}}, so this page may be incomplete', { kinds: unreadable });
  }
  const warnings = [...narrowed, notListed].filter(Boolean);
  const gaps = [stillLoading, ...warnings].filter(Boolean);

  const notices = (
    <>
      {stillLoading && (
        <Alert severity="info" role="status">
          {stillLoading}
        </Alert>
      )}
      {warnings.map(warning => (
        <Alert key={warning} severity="warning">
          {warning}
        </Alert>
      ))}
    </>
  );

  return { ...data, loading, gaps, notices };
}
