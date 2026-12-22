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
import { Link, Loader, SectionBox, Table } from '@kinvolk/headlamp-plugin/lib/CommonComponents';
import {
  Alert,
  Autocomplete,
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  MenuItem,
  TextField,
  Typography,
} from '@mui/material';
import React from 'react';
import { grantsNothing, isClusterScoped } from '../../rbac/analysis/catalogue';
import { AccessEntry, AccessQuery, whoCan } from '../../rbac/graph/whoCan';
import RiskBadge from '../RiskBadge/RiskBadge';
import { ratingLabel, ratingRank } from '../RiskBadge/riskColumn';
import { useRiskText } from '../RiskBadge/useRiskText';
import FindingList from '../SecurityFindings/FindingList';
import { useRbacData } from '../useRbacData';
import ReportButtons from './ReportButtons';

const VERBS = ['get', 'list', 'watch', 'create', 'update', 'patch', 'delete', 'deletecollection'];

interface Known {
  group: string;
  resource: string;
}

/** The resources that some role names, as suggestions. */
function knownResources(roles: Iterable<{ rules?: { [key: string]: string[] | undefined }[] }>) {
  const found = new Map<string, Known>();
  for (const role of roles) {
    for (const { apiGroups = [], resources = [] } of role.rules ?? []) {
      for (const group of apiGroups) {
        for (const resource of resources) {
          if (group === '*' || resource.startsWith('*') || grantsNothing(resource)) continue;
          found.set(`${resource} ${group}`, { group, resource });
        }
      }
    }
  }
  return [...found.values()].sort((a, b) =>
    `${a.resource} ${a.group}`.localeCompare(`${b.resource} ${b.group}`)
  );
}

/** Where each grant of the answer comes from (E1 to E3). */
function AccessFindings({ entry, note }: { entry: AccessEntry; note?: string }) {
  const { t } = useTranslation();
  const { scope } = useRiskText();
  const superuser = entry.ownFindings.filter(f => f.id === 'B04');
  const covered = entry.ownFindings.filter(f => f.id !== 'B04');

  return (
    <>
      {!entry.rating.complete && (
        <Alert severity="warning">
          {note ?? t('Not everything could be read, so this rating may be too low')}
        </Alert>
      )}
      {superuser.length > 0 && (
        <FindingList
          label={t('From the group itself, not from any role or binding')}
          findings={superuser}
        />
      )}
      {covered.length > 0 && (
        <FindingList label={t('Because of who this covers')} findings={covered} />
      )}
      {entry.grants.map(({ binding, role, namespace, findings }) => (
        <FindingList
          key={[binding.kind, binding.namespace, binding.name].join('/')}
          label={t('From {{kind}} {{name}}, by binding {{binding}}, {{scope}}', {
            kind: role!.kind,
            name: role!.name,
            binding: binding.name,
            scope: scope(namespace),
          })}
          findings={findings}
        />
      ))}
    </>
  );
}

/** Section 8 of the rules: every subject that can access a resource, and through what. */
export default function AccessAuditPage() {
  const { t } = useTranslation();
  const { scope } = useRiskText();
  const { index, bindings, clusters, loading, isListed, gaps, notices } = useRbacData();
  const [resource, setResource] = React.useState('');
  const [group, setGroup] = React.useState('');
  const [verb, setVerb] = React.useState('');
  const [namespace, setNamespace] = React.useState('');
  const [name, setName] = React.useState('');
  // Which entry is explained, not a copy of it, so that the dialog follows updates.
  const [explainedKey, setExplained] = React.useState<string | null>(null);
  /** The group that choosing a suggestion filled in, to clear with the resource. */
  const suggested = React.useRef(false);
  const titleId = React.useId();

  const known = React.useMemo(() => knownResources(index.values() as any), [index]);
  const asked = resource.trim();
  const inGroup = group.trim();
  const clusterScoped = isClusterScoped(inGroup, asked);
  const groupName = (g: string) => g || t('core');
  const namedIn = known.filter(k => k.resource === asked).map(k => k.group);
  const otherGroups = namedIn.filter(g => g !== inGroup).map(groupName);
  let groupHint = t('Empty means the core group');
  if (otherGroups.length) {
    groupHint = t('Also named in the API group {{groups}}', { groups: otherGroups.join(', ') });
  } else if (asked && !namedIn.includes(inGroup)) {
    groupHint = t('No role names this resource in this group');
  }
  const inNamespace = clusterScoped ? '' : namespace.trim();
  const named = name.trim();

  const query = React.useMemo<AccessQuery | null>(
    () =>
      asked
        ? {
            group: inGroup,
            resource: asked,
            verb: verb || undefined,
            namespace: inNamespace || undefined,
            name: named || undefined,
          }
        : null,
    [asked, inGroup, verb, inNamespace, named]
  );
  const answer = React.useMemo(
    () => (query ? whoCan(bindings, index, query, { clusters, isListed }) : null),
    [bindings, index, clusters, isListed, query]
  );

  /** W3: a "*" whose every source names objects does not include create or deletecollection. */
  const verbsText = (e: AccessEntry) => {
    const stars = e.grants.filter(g => g.verbs.includes('*'));
    const limited = !asked.includes('/') && stars.length > 0 && stars.every(g => g.names);
    const any = limited ? t('any verb except create and deletecollection') : t('any verb (*)');
    return e.verbs.map(v => (v === '*' ? any : v)).join(', ');
  };

  const severalClusters = new Set(answer?.entries.map(e => e.cluster)).size > 1;
  const scopesOf = (e: AccessEntry) =>
    [...new Set(e.grants.length ? e.grants.map(g => scope(g.namespace)) : [scope(undefined)])].join(
      ', '
    );

  const keyOf = (e: AccessEntry) => JSON.stringify([e.cluster, e.kind, e.namespace, e.name]);
  const explained = answer?.entries.find(e => keyOf(e) === explainedKey);
  const bindingName = (b: AccessEntry['missing'][number]) =>
    `${b.namespace ? `${b.namespace}/` : ''}${b.name} (${b.roleRef?.kind} ${b.roleRef?.name})`;
  /** E4: what could not be read, for one row. */
  const missingNote = (e: AccessEntry) =>
    e.missing.length
      ? t('Could not read {{roles}}, so this rating may be too low', {
          roles: e.missing.map(bindingName).join(', '),
        })
      : undefined;

  const columns = [
    { header: t('Kind'), gridTemplate: 'min-content', accessorFn: (e: AccessEntry) => e.kind },
    { header: t('Name'), gridTemplate: 1.5, accessorFn: (e: AccessEntry) => e.name },
    {
      header: t('Namespace'),
      gridTemplate: 'min-content',
      accessorFn: (e: AccessEntry) => e.namespace ?? '',
    },
    ...(severalClusters
      ? [{ header: t('Cluster'), accessorFn: (e: AccessEntry) => e.cluster ?? '' }]
      : []),
    {
      header: t('Verbs'),
      accessorFn: verbsText,
    },
    {
      header: t('Granted by'),
      gridTemplate: 2,
      accessorFn: (e: AccessEntry) =>
        e.grants.map(g => `${g.binding.name} ${g.role!.name}`).join(' '),
      Cell: ({ row }: { row: { original: AccessEntry } }) => (
        <Box sx={{ display: 'flex', flexDirection: 'column' }}>
          {!row.original.grants.length && t('The group itself')}
          {row.original.grants.map(({ binding, role, names }) => (
            <Box key={`${binding.namespace}/${binding.name}`}>
              <Link
                routeName={binding.kind === 'RoleBinding' ? 'roleBinding' : 'clusterRoleBinding'}
                params={{ name: binding.name, namespace: binding.namespace }}
                activeCluster={binding.cluster}
              >
                {binding.namespace ? `${binding.namespace}/${binding.name}` : binding.name}
              </Link>
              {' → '}
              <Link
                routeName={role!.kind === 'Role' ? 'role' : 'clusterrole'}
                params={{ name: role!.name, namespace: role!.namespace }}
                activeCluster={role!.cluster}
              >
                {role!.namespace ? `${role!.namespace}/${role!.name}` : role!.name}
              </Link>
              {names && (
                <Typography variant="body2">
                  {t('Only for {{names}}', { names: names.join(', ') })}
                </Typography>
              )}
            </Box>
          ))}
        </Box>
      ),
    },
    { header: t('Scope'), accessorFn: scopesOf },
    {
      header: t('Origin'),
      gridTemplate: 'min-content',
      filterVariant: 'multi-select' as const,
      accessorFn: (e: AccessEntry) => (e.builtIn ? t('Built-in') : t('Custom')),
    },
    {
      header: t('Risk'),
      gridTemplate: 'max-content',
      accessorFn: (e: AccessEntry) => ratingLabel(e.rating),
      sortingFn: (a: { original: AccessEntry }, b: { original: AccessEntry }) =>
        ratingRank(a.original.rating) - ratingRank(b.original.rating),
      Cell: ({ row }: { row: { original: AccessEntry } }) => (
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <RiskBadge
            rating={row.original.rating}
            scope={scopesOf(row.original)}
            note={missingNote(row.original)}
          />
          <Button
            size="small"
            aria-label={t('Why is {{name}} rated this way', { name: row.original.name })}
            onClick={() => setExplained(keyOf(row.original))}
          >
            {t('Why?')}
          </Button>
        </Box>
      ),
    },
  ];

  const field = { size: 'small' as const, sx: { minWidth: '14em' } };

  return (
    <SectionBox title={t('Access audit')}>
      <Typography variant="body2">
        {t('Who the roles and bindings let access a resource, not who has accessed it')}
      </Typography>
      {notices}
      <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 2, my: 2, alignItems: 'flex-start' }}>
        <Autocomplete
          freeSolo
          options={known}
          inputValue={resource}
          onInputChange={(_, value, reason) => {
            setResource(value);
            if (reason !== 'reset' && suggested.current) {
              suggested.current = false;
              setGroup('');
            }
          }}
          onChange={(_, option) => {
            if (option && typeof option !== 'string') {
              setGroup(option.group);
              suggested.current = true;
            }
          }}
          getOptionLabel={o => (typeof o === 'string' ? o : o.resource)}
          renderOption={(props, o) => (
            <li {...props} key={`${o.resource} ${o.group}`}>
              {o.group ? `${o.resource} (${o.group})` : o.resource}
            </li>
          )}
          renderInput={params => <TextField {...params} {...field} label={t('Resource')} />}
        />
        <TextField
          {...field}
          label={t('API group')}
          value={group}
          onChange={e => {
            suggested.current = false;
            setGroup(e.target.value);
          }}
          helperText={groupHint}
        />
        <TextField
          {...field}
          select
          label={t('Verb')}
          value={verb}
          onChange={e => setVerb(e.target.value)}
        >
          <MenuItem value="">{t('Any')}</MenuItem>
          {VERBS.map(v => (
            <MenuItem key={v} value={v}>
              {v}
            </MenuItem>
          ))}
        </TextField>
        <TextField
          {...field}
          label={t('Namespace')}
          value={clusterScoped ? '' : namespace}
          disabled={clusterScoped}
          onChange={e => setNamespace(e.target.value)}
          helperText={clusterScoped ? t('This resource is not namespaced') : t('Empty means all')}
        />
        <TextField
          {...field}
          label={t('Object name')}
          value={name}
          onChange={e => setName(e.target.value)}
        />
      </Box>
      {!!answer?.unresolved.length && (
        <Alert severity="warning">
          {t(
            'Some bindings refer to roles that could not be read, so this answer may be incomplete ({{bindings}})',
            {
              bindings: answer.unresolved.map(bindingName).join(', '),
            }
          )}
        </Alert>
      )}
      <ReportButtons
        source={{ index, bindings, clusters, isListed, gaps }}
        query={query}
        namespace={inNamespace || undefined}
        disabled={loading}
      />
      {loading ? (
        <Loader title={t('Loading roles and bindings')} />
      ) : answer ? (
        <Table columns={columns} data={answer.entries} />
      ) : (
        <Typography variant="body2">{t('Enter a resource to see who can access it')}</Typography>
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
            <AccessFindings entry={explained} note={missingNote(explained)} />
          </DialogContent>
          <DialogActions>
            <Button onClick={() => setExplained(null)}>{t('Close')}</Button>
          </DialogActions>
        </Dialog>
      )}
    </SectionBox>
  );
}
