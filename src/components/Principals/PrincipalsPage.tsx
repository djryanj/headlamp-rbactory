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
import { Link, Loader, SectionBox, Table } from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import {
  Alert,
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
} from '@mui/material';
import React from 'react';
import { getLevelPriority } from '../../rbac/analysis/severity';
import { listPrincipals, Principal } from '../../rbac/graph/principals';
import { indexRoles } from '../../rbac/graph/roleRef';
import { BindingObject, RoleObject, toBinding, toIndexedRole } from '../rbacObjects';
import { LEVEL_LABELS } from '../RiskBadge/levelLabels';
import RiskBadge from '../RiskBadge/RiskBadge';
import { PrincipalFindings } from '../SecurityFindings/SecuritySection';

/** A column of links, one per line. */
function Links({ children }: { children: React.ReactNode }) {
  return <Box sx={{ display: 'flex', flexDirection: 'column' }}>{children}</Box>;
}

/** Every user, group and service account named by a binding, with its roles and risk. */
export default function PrincipalsPage() {
  const { t } = useTranslation();
  const [explained, setExplained] = React.useState<Principal | null>(null);
  const titleId = React.useId();
  const lists = {
    Roles: K8s.ResourceClasses.Role.useList(),
    ClusterRoles: K8s.ResourceClasses.ClusterRole.useList(),
    RoleBindings: K8s.ResourceClasses.RoleBinding.useList(),
    ClusterRoleBindings: K8s.ResourceClasses.ClusterRoleBinding.useList(),
  };
  const items = (name: keyof typeof lists) => lists[name].items as unknown[] | null;
  const [roles, clusterRoles, roleBindings, clusterRoleBindings] = [
    items('Roles'),
    items('ClusterRoles'),
    items('RoleBindings'),
    items('ClusterRoleBindings'),
  ];

  const principals = React.useMemo(() => {
    const index = indexRoles(
      ([...(roles ?? []), ...(clusterRoles ?? [])] as RoleObject[]).map(toIndexedRole)
    );
    const bindings = [...(roleBindings ?? []), ...(clusterRoleBindings ?? [])] as BindingObject[];
    return listPrincipals(bindings.map(toBinding), index);
  }, [roles, clusterRoles, roleBindings, clusterRoleBindings]);

  const names = Object.keys(lists) as (keyof typeof lists)[];
  // A forbidden or failed list has errors and no items; that is not "still loading".
  const loading = names.some(n => !lists[n].items && !lists[n].errors?.length);
  const unreadable = names.filter(n => lists[n].errors?.length);
  const severalClusters = new Set(principals.map(p => p.cluster)).size > 1;

  const columns = [
    { header: t('Kind'), gridTemplate: 'min-content', accessorFn: (p: Principal) => p.kind },
    { header: t('Name'), gridTemplate: 1.5, accessorFn: (p: Principal) => p.name },
    {
      header: t('Namespace'),
      gridTemplate: 'min-content',
      accessorFn: (p: Principal) => p.namespace ?? '',
    },
    ...(severalClusters
      ? [{ header: t('Cluster'), accessorFn: (p: Principal) => p.cluster ?? '' }]
      : []),
    {
      header: t('Bindings'),
      gridTemplate: 1.5,
      accessorFn: (p: Principal) => p.bindings.map(b => b.name).join(' '),
      Cell: ({ row }: { row: { original: Principal } }) => (
        <Links>
          {row.original.bindings.map(b => (
            <Link
              key={`${b.namespace}/${b.name}`}
              routeName={b.kind === 'RoleBinding' ? 'roleBinding' : 'clusterRoleBinding'}
              params={{ name: b.name, namespace: b.namespace }}
              activeCluster={b.cluster}
            >
              {b.namespace ? `${b.namespace}/${b.name}` : b.name}
            </Link>
          ))}
        </Links>
      ),
    },
    {
      header: t('Roles'),
      gridTemplate: 2,
      accessorFn: (p: Principal) => p.roles.map(r => r.name).join(' '),
      Cell: ({ row }: { row: { original: Principal } }) => (
        <Links>
          {row.original.roles.map(r => (
            <Link
              key={`${r.namespace}/${r.name}`}
              routeName={r.kind === 'Role' ? 'role' : 'clusterrole'}
              params={{ name: r.name, namespace: r.namespace }}
              activeCluster={r.cluster}
            >
              {r.namespace ? `${r.namespace}/${r.name}` : r.name}
            </Link>
          ))}
        </Links>
      ),
    },
    {
      header: t('Risk'),
      gridTemplate: 'max-content',
      accessorFn: (p: Principal) => LEVEL_LABELS[p.risk.level],
      sortingFn: (a: { original: Principal }, b: { original: Principal }) =>
        getLevelPriority(a.original.risk.level) - getLevelPriority(b.original.risk.level),
      Cell: ({ row }: { row: { original: Principal } }) => (
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <RiskBadge
            risk={row.original.risk}
            note={
              row.original.missingRoles
                ? t('Some roles could not be read, so the rating may be too low')
                : undefined
            }
          />
          <Button
            size="small"
            aria-label={t('Why is {{name}} rated this way', { name: row.original.name })}
            onClick={() => setExplained(row.original)}
          >
            {t('Why?')}
          </Button>
        </Box>
      ),
    },
  ];

  return (
    <SectionBox title={t('Principals')}>
      {unreadable.length > 0 && (
        <Alert severity="warning">
          {t('Could not list {{kinds}}, so this page may be incomplete', {
            kinds: unreadable.join(', '),
          })}
        </Alert>
      )}
      {loading ? (
        <Loader title={t('Loading principals')} />
      ) : (
        <Table columns={columns} data={principals} />
      )}
      {explained && (
        <Dialog
          open
          onClose={() => setExplained(null)}
          maxWidth="md"
          fullWidth
          aria-labelledby={titleId}
        >
          <DialogTitle id={titleId}>{[explained.kind, explained.name].join(' ')}</DialogTitle>
          <DialogContent>
            <PrincipalFindings principal={explained} />
          </DialogContent>
          <DialogActions>
            <Button onClick={() => setExplained(null)}>{t('Close')}</Button>
          </DialogActions>
        </Dialog>
      )}
    </SectionBox>
  );
}
