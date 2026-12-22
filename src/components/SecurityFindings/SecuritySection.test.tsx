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
import { cleanup, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import SecuritySection, { PrincipalFindings } from './SecuritySection';

let clusterRoles: { items: unknown[] | null; errors: unknown[] | null };

vi.mock('@kinvolk/headlamp-plugin/lib', () => ({
  useTranslation: () => ({
    t: (key: string, values?: Record<string, string>) =>
      key.replace(/{{(\w+)}}/g, (_, name) => values?.[name] ?? ''),
  }),
  K8s: {
    ResourceClasses: {
      Role: { useList: () => ({ items: [], errors: null }) },
      ClusterRole: { useList: () => clusterRoles },
    },
  },
}));
vi.mock('@kinvolk/headlamp-plugin/lib/CommonComponents', () => ({
  SectionBox: ({ title, children }: any) => (
    <section>
      <h2>{title}</h2>
      {children}
    </section>
  ),
}));

const rules = [
  { apiGroups: [''], resources: ['secrets'], verbs: ['get', 'list'] },
  { apiGroups: ['apps'], resources: ['deployments'], verbs: ['delete'] },
];
const clusterRole = { kind: 'ClusterRole', cluster: 'c', metadata: { name: 'ops' }, rules };
const binding = (kind: string, name = 'ops') => ({
  kind,
  cluster: 'c',
  metadata: { name: 'b', namespace: kind === 'RoleBinding' ? 'demo' : undefined },
  roleRef: { kind: 'ClusterRole', name },
  subjects: [{ kind: 'Group', name: 'system:authenticated' }],
});

beforeEach(() => {
  clusterRoles = { items: [clusterRole], errors: null };
});
afterEach(cleanup);

const finding = (title: string) => screen.getByRole('listitem', { name: title });

describe('SecuritySection', () => {
  it('renders nothing for other kinds, or before the resource has loaded', () => {
    expect(render(<SecuritySection resource={{ kind: 'Pod' }} />).container).toBeEmptyDOMElement();
    expect(render(<SecuritySection resource={null} />).container).toBeEmptyDOMElement();
  });

  it('says which resources and verbs caused each finding, most severe first', () => {
    render(<SecuritySection resource={clusterRole} />);
    expect(screen.getAllByRole('listitem').map(i => i.getAttribute('aria-label'))).toEqual([
      'Destructive Permissions',
      'Sensitive Resource Access',
      'Cluster-Wide Scope',
    ]);
    expect(finding('Destructive Permissions')).toHaveTextContent('deployments delete');
    expect(finding('Destructive Permissions')).not.toHaveTextContent('secrets');
    expect(finding('Sensitive Resource Access')).toHaveTextContent('secrets get, list');
    expect(finding('Sensitive Resource Access')).toHaveTextContent('Critical (sensitive)');
  });

  it('shows the rules behind a finding on request', async () => {
    render(<SecuritySection resource={clusterRole} />);
    const destructive = finding('Destructive Permissions');
    expect(within(destructive).queryByRole('table')).not.toBeInTheDocument();

    const toggle = within(destructive).getByRole('button', { name: 'Show matching rules (1)' });
    await userEvent.click(toggle);

    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    const rows = within(destructive).getAllByRole('row');
    expect(rows).toHaveLength(2);
    expect(rows[1]).toHaveTextContent('apps');
    expect(rows[1]).toHaveTextContent('deployments');
    expect(rows[1]).toHaveTextContent('delete');
  });

  it('spells out a wildcard', () => {
    render(
      <SecuritySection
        resource={{ ...clusterRole, rules: [{ apiGroups: ['*'], resources: ['*'], verbs: ['*'] }] }}
      />
    );
    expect(finding('Cluster Admin Equivalent')).toHaveTextContent(
      /any resource \(\*\)\s*any verb \(\*\)/
    );
  });

  it('says when a lower rating is because the objects are named', () => {
    const rules = [{ resources: ['configmaps'], resourceNames: ['one'], verbs: ['get'] }];
    render(<SecuritySection resource={{ ...clusterRole, kind: 'Role', rules }} />);
    const sensitive = finding('Sensitive Resource Access');
    expect(sensitive).toHaveTextContent('Medium');
    expect(sensitive).toHaveTextContent('Limited to named objects');
  });

  it('says so when there are no findings, without claiming the role is safe', () => {
    render(<SecuritySection resource={{ ...clusterRole, kind: 'Role', rules: [] }} />);
    expect(screen.getByText(/No findings\. |No findings/)).toBeInTheDocument();
    expect(screen.queryByRole('listitem')).not.toBeInTheDocument();
  });

  it('separates what comes from a binding from what comes from its role', () => {
    render(<SecuritySection resource={binding('RoleBinding')} />);
    const fromBinding = screen.getByRole('list', { name: 'From this binding' });
    const fromRole = screen.getByRole('list', { name: 'From ClusterRole ops' });
    expect(within(fromBinding).getByRole('listitem')).toHaveTextContent('system:authenticated');
    expect(within(fromRole).getAllByRole('listitem')).toHaveLength(2);
  });

  it('says when the role of a binding cannot be read', () => {
    render(<SecuritySection resource={binding('RoleBinding', 'gone')} />);
    expect(screen.getByRole('alert')).toHaveTextContent('Role not found or not readable');
  });
});

describe('PrincipalFindings', () => {
  it('explains each role of a principal separately', () => {
    const role = (name: string, verbs: string[]) => ({
      kind: 'ClusterRole',
      name,
      rules: [{ resources: ['secrets'], verbs }],
    });
    render(
      <PrincipalFindings
        principal={
          {
            kind: 'User',
            name: 'ann',
            bindings: [],
            roles: [role('a', ['get']), role('b', ['list'])],
            clusterWideRoles: [],
          } as any
        }
      />
    );
    expect(screen.getByRole('list', { name: 'From ClusterRole a' })).toHaveTextContent(
      'secrets get'
    );
    expect(screen.getByRole('list', { name: 'From ClusterRole b' })).toHaveTextContent(
      'secrets list'
    );
  });
});
