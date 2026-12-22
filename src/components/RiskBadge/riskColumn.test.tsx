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
import { addRiskColumn } from './riskColumn';

// What the mocked role lists return; null items mean still loading unless there are errors.
let clusterRoles: { items: unknown[] | null; errors: unknown[] | null };

vi.mock('@kinvolk/headlamp-plugin/lib', () => ({
  useTranslation: () => ({ t: (key: string) => key }),
  K8s: {
    ResourceClasses: {
      Role: { useList: () => ({ items: [], errors: null }) },
      ClusterRole: { useList: () => clusterRoles },
    },
  },
}));

beforeEach(() => {
  clusterRoles = {
    items: [{ kind: 'ClusterRole', cluster: 'c', metadata: { name: 'god' }, rules: admin.rules }],
    errors: null,
  };
});
afterEach(cleanup);

const admin = {
  kind: 'ClusterRole',
  rules: [{ apiGroups: ['*'], resources: ['*'], verbs: ['*'] }],
};
const reader = { kind: 'Role', rules: [{ apiGroups: [''], resources: ['pods'], verbs: ['get'] }] };

function riskColumn() {
  const columns = addRiskColumn({ id: 'headlamp-roles', columns: ['type', 'namespace', 'age'] });
  return columns[2] as any;
}

describe('addRiskColumn', () => {
  it('leaves other tables alone', () => {
    const columns = ['name', 'age'];
    expect(addRiskColumn({ id: 'headlamp-pods', columns })).toBe(columns);
  });

  it('adds one Risk column before age on the roles table, even when run twice', () => {
    const once = addRiskColumn({ id: 'headlamp-roles', columns: ['type', 'age'] });
    const twice = addRiskColumn({ id: 'headlamp-roles', columns: once });
    expect(twice.map((c: any) => c.label ?? c)).toEqual(['type', 'Risk', 'age']);
  });

  it('appends the column when there is no age column', () => {
    const columns = addRiskColumn({ id: 'headlamp-roles', columns: ['type'] });
    expect((columns[1] as any).label).toBe('Risk');
  });

  it('gives a filterable value and sorts by severity, not alphabetically', () => {
    const column = riskColumn();
    expect(column.getValue(admin)).toBe('Critical (destructive)');
    expect(column.getValue(reader)).toBe('No findings');
    expect(column.sort(admin, reader)).toBeGreaterThan(0);
  });

  it('renders a focusable badge that lists the findings', async () => {
    render(riskColumn().render(admin));
    await userEvent.tab();
    expect(screen.getByText('Critical (destructive)').closest('[tabindex="0"]')).toHaveFocus();
    expect(await screen.findByRole('tooltip')).toHaveTextContent('Cluster Admin Equivalent');
  });
});

const bindingTo = (name: string) => ({
  kind: 'RoleBinding',
  cluster: 'c',
  metadata: { name: 'b', namespace: 'demo' },
  roleRef: { kind: 'ClusterRole', name },
  subjects: [{ kind: 'User', name: 'ann' }],
});

function bindingColumn() {
  const columns = addRiskColumn({ id: 'headlamp-rolebindings', columns: ['name', 'age'] });
  return columns[1] as any;
}

describe('addRiskColumn on the role bindings table', () => {
  it('rates a binding by the role it refers to, and sorts with it', () => {
    const column = bindingColumn();
    render(column.render(bindingTo('god')));
    expect(screen.getByText('Critical (destructive)')).toBeInTheDocument();
    expect(column.sort(bindingTo('god'), bindingTo('missing'))).toBeGreaterThan(0);
    expect(column.disableFiltering).toBe(true);
  });

  it('says the risk is unknown when the role cannot be read', async () => {
    clusterRoles = { items: null, errors: [new Error('forbidden')] };
    render(bindingColumn().render(bindingTo('god')));
    expect(screen.getByText('Unknown')).toBeInTheDocument();
    await userEvent.tab();
    expect(await screen.findByRole('tooltip')).toHaveTextContent('Role not found or not readable');
  });

  it('shows no level while the roles are loading', () => {
    clusterRoles = { items: null, errors: null };
    render(bindingColumn().render(bindingTo('god')));
    expect(screen.getByText('…')).toBeInTheDocument();
  });
});
