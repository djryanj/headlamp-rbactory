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

import '@testing-library/jest-dom/vitest';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { addRiskColumns } from './riskColumn';

// What the mocked role lists return; null items mean still loading unless there are errors.
let clusterRoles: { items: unknown[] | null; errors: unknown[] | null };

vi.mock('@kinvolk/headlamp-plugin/lib', () => ({
  useTranslation: () => ({
    t: (key: string, values?: Record<string, string>) =>
      key.replace(/{{(\w+)}}/g, (_, name) => values?.[name] ?? ''),
  }),
  K8s: {
    useSelectedClusters: () => ['c'],
    cluster: { getAllowedNamespaces: () => [] },
    ResourceClasses: {
      Role: { useList: () => ({ items: [], errors: null }) },
      ClusterRole: { useList: () => clusterRoles },
    },
  },
}));

const everything = [{ apiGroups: ['*'], resources: ['*'], verbs: ['*'] }];
const admin = { kind: 'ClusterRole', metadata: { name: 'god' }, rules: everything };
const reader = {
  kind: 'Role',
  metadata: { name: 'r', labels: { 'kubernetes.io/bootstrapping': 'rbac-defaults' } },
  rules: [{ apiGroups: [''], resources: ['pods'], verbs: ['get'] }],
};

beforeEach(() => {
  clusterRoles = { items: [{ ...admin, cluster: 'c' }], errors: null };
});
afterEach(cleanup);

const columnsOf = (id: string) =>
  addRiskColumns({ id, columns: ['name', 'age'] as any[] }) as any[];
const risk = (id: string) => columnsOf(id)[1];
const origin = (id: string) => columnsOf(id)[2];

describe('addRiskColumns', () => {
  it('leaves other tables alone', () => {
    const columns = ['name', 'age'];
    expect(addRiskColumns({ id: 'headlamp-pods', columns })).toBe(columns);
  });

  it('adds Risk and Origin before age, even when run twice', () => {
    const once = columnsOf('headlamp-roles');
    const twice = addRiskColumns({ id: 'headlamp-roles', columns: once }) as any[];
    expect(twice.map(c => c.label ?? c)).toEqual(['name', 'Risk', 'Origin', 'age']);
  });

  it('F3 lets built-in roles and bindings be filtered', () => {
    for (const id of ['headlamp-roles', 'headlamp-rolebindings']) {
      expect(origin(id).getValue(reader)).toBe('Built-in');
      expect(origin(id).getValue(admin)).toBe('Custom');
      expect(origin(id).filterVariant).toBe('multi-select');
    }
  });

  it('gives a role a value and sorts by level', () => {
    const column = risk('headlamp-roles');
    expect(column.getValue(admin)).toBe('Critical (destructive)');
    expect(column.getValue(reader)).toBe('Low');
    expect(column.sort(admin, reader)).toBeGreaterThan(0);
  });

  it('S4 shows the scope with a rating', async () => {
    render(risk('headlamp-roles').render(admin));
    await userEvent.tab();
    expect(await screen.findByRole('tooltip')).toHaveTextContent('Rated as bound cluster-wide');
  });

  it('E5 notes that "No findings" is not every risk', async () => {
    const empty = { kind: 'Role', metadata: { name: 'e', namespace: 'demo' }, rules: [] };
    render(risk('headlamp-roles').render(empty));
    await userEvent.tab();
    const tooltip = await screen.findByRole('tooltip');
    expect(tooltip).toHaveTextContent('Rated in namespace demo');
    expect(tooltip).toHaveTextContent('Not every risk is checked');
  });

  it('renders a focusable badge listing the rule IDs', async () => {
    render(risk('headlamp-roles').render(admin));
    await userEvent.tab();
    expect(screen.getByText('Critical (destructive)').closest('[tabindex="0"]')).toHaveFocus();
    expect(await screen.findByRole('tooltip')).toHaveTextContent('R01 Full control');
  });
});

const bindingTo = (name: string, group = 'system:authenticated') => ({
  kind: 'RoleBinding',
  cluster: 'c',
  metadata: { name: 'b', namespace: 'demo' },
  roleRef: { kind: 'ClusterRole', name },
  subjects: [{ kind: 'Group', name: group }],
});

describe('addRiskColumns on the role bindings table', () => {
  it('rates a binding with its role, and sorts with it', () => {
    const column = risk('headlamp-rolebindings');
    render(column.render(bindingTo('god')));
    expect(screen.getByText('Critical (destructive)')).toBeInTheDocument();
    expect(column.sort(bindingTo('god'), bindingTo('gone'))).toBeGreaterThan(0);
    expect(column.disableFiltering).toBe(true);
  });

  it('B07 says "at least" when the role cannot be read but the subjects are a finding', () => {
    clusterRoles = { items: null, errors: [new Error('forbidden')] };
    render(risk('headlamp-rolebindings').render(bindingTo('god')));
    expect(screen.getByText('At least Low')).toBeInTheDocument();
  });

  it('B07 says unknown when there is nothing else to report', async () => {
    render(risk('headlamp-rolebindings').render(bindingTo('gone', 'ops')));
    expect(screen.getByText('Unknown')).toBeInTheDocument();
    await userEvent.tab();
    expect(await screen.findByRole('tooltip')).toHaveTextContent('Role not found or not readable');
  });

  it('does not call a role missing while its cluster is still loading', () => {
    clusterRoles = { items: [], errors: null, isFetching: true, clusterResults: {} } as any;
    render(risk('headlamp-rolebindings').render(bindingTo('god')));
    expect(screen.getByText('…')).toBeInTheDocument();
  });

  it('shows no level while the roles are loading', () => {
    clusterRoles = { items: null, errors: null };
    render(risk('headlamp-rolebindings').render(bindingTo('god')));
    expect(screen.getByText('…')).toBeInTheDocument();
  });
});
