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
import PrincipalsPage from './PrincipalsPage';

interface List {
  items: unknown[] | null;
  errors: unknown[] | null;
}
let lists: Record<'Role' | 'ClusterRole' | 'RoleBinding' | 'ClusterRoleBinding', List>;

let selected: string[];
let allowed: Record<string, string[]>;

vi.mock('@kinvolk/headlamp-plugin/lib', () => ({
  useTranslation: () => ({
    t: (key: string, values?: Record<string, string>) =>
      key.replace(/{{(\w+)}}/g, (_, name) => values?.[name] ?? ''),
  }),
  K8s: {
    useSelectedClusters: () => selected,
    cluster: { getAllowedNamespaces: (c: string) => allowed[c] ?? [] },
    ResourceClasses: {
      Role: { useList: () => lists.Role },
      ClusterRole: { useList: () => lists.ClusterRole },
      RoleBinding: { useList: () => lists.RoleBinding },
      ClusterRoleBinding: { useList: () => lists.ClusterRoleBinding },
    },
  },
}));

// Headlamp's components, reduced to what these tests read.
vi.mock('@kinvolk/headlamp-plugin/lib/CommonComponents', () => ({
  SectionBox: ({ title, children }: any) => (
    <section>
      <h1>{title}</h1>
      {children}
    </section>
  ),
  Loader: ({ title }: any) => <p>{title}</p>,
  Link: ({ routeName, params, children }: any) => (
    <a href={[routeName, params.namespace, params.name].filter(Boolean).join('/')}>{children}</a>
  ),
  Table: ({ columns, data }: any) => (
    <table>
      <tbody>
        {data.map((row: any, i: number) => (
          <tr key={i}>
            {columns.map((c: any) => (
              <td key={c.header}>
                {c.Cell ? <c.Cell row={{ original: row }} /> : c.accessorFn(row)}
              </td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  ),
}));

const list = (...items: unknown[]): List => ({ items, errors: null });
const forbidden: List = { items: null, errors: [new Error('forbidden')] };
const object = (kind: string, name: string, namespace: string | undefined, rest: object) => ({
  kind,
  cluster: 'c',
  metadata: { name, namespace },
  ...rest,
});
const subjects = [{ kind: 'User', name: 'ann' }];
// system:masters is always listed too (P6).
const annRow = () => screen.getByRole('row', { name: /ann/ });

beforeEach(() => {
  selected = [];
  allowed = {};
  lists = {
    Role: list(
      object('Role', 'secrets', 'demo', {
        rules: [{ apiGroups: [''], resources: ['secrets'], verbs: ['get'] }],
      })
    ),
    ClusterRole: list(),
    RoleBinding: list(
      object('RoleBinding', 'b', 'demo', { roleRef: { kind: 'Role', name: 'secrets' }, subjects })
    ),
    ClusterRoleBinding: list(),
  };
});
afterEach(cleanup);

describe('PrincipalsPage', () => {
  it('shows each subject with its bindings, roles and risk', () => {
    render(<PrincipalsPage />);
    const row = annRow();
    expect(row).toHaveTextContent('User');
    expect(row).toHaveTextContent('ann');
    expect(within(row).getByRole('link', { name: 'demo/secrets' })).toHaveAttribute(
      'href',
      'role/demo/secrets'
    );
    expect(within(row).getByRole('link', { name: 'demo/b' })).toHaveAttribute(
      'href',
      'roleBinding/demo/b'
    );
    expect(row).toHaveTextContent('Critical (sensitive)');
    expect(row).toHaveTextContent('Custom');
  });

  it('explains a rating on request', async () => {
    render(<PrincipalsPage />);
    await userEvent.click(screen.getByRole('button', { name: 'Why is ann rated this way' }));
    const dialog = screen.getByRole('dialog', { name: 'User ann' });
    expect(
      within(dialog).getByRole('list', {
        name: 'From Role secrets, by binding b, in namespace demo',
      })
    ).toHaveTextContent('secrets get');
  });

  it('F3 can hide built-in principals', async () => {
    const labels = { 'kubernetes.io/bootstrapping': 'rbac-defaults' };
    lists.ClusterRoleBinding = list({
      kind: 'ClusterRoleBinding',
      cluster: 'c',
      metadata: { name: 'system:x', labels },
      roleRef: { kind: 'ClusterRole', name: 'gone' },
      subjects: [{ kind: 'Group', name: 'system:x' }],
    });
    render(<PrincipalsPage />);
    expect(screen.getAllByRole('row')).toHaveLength(3);
    await userEvent.click(screen.getByRole('checkbox', { name: 'Hide built-in' }));
    expect(screen.getAllByRole('row')).toHaveLength(1);
    expect(screen.getByRole('row')).toHaveTextContent('ann');
  });

  const answered = (...items: unknown[]) => ({
    items,
    errors: null,
    isFetching: false,
    clusterResults: { c: {}, d: {} },
  });
  const inCluster = (cluster: string, name: string) => ({
    ...object('RoleBinding', 'b-' + name, 'demo', {
      roleRef: { kind: 'Role', name: 'secrets' },
      subjects: [{ kind: 'User', name }],
    }),
    cluster,
  });

  it('shows the clusters that have answered, and says which are still loading', () => {
    selected = ['c', 'd'];
    lists.Role = answered(...lists.Role.items!);
    lists.ClusterRole = answered();
    lists.ClusterRoleBinding = answered();
    lists.RoleBinding = {
      ...answered(inCluster('c', 'ann'), inCluster('d', 'bob')),
      isFetching: true,
      clusterResults: { c: {} },
    } as List;
    render(<PrincipalsPage />);
    expect(screen.getByRole('status')).toHaveTextContent('Still loading d');
    expect(screen.getByRole('table')).toHaveTextContent('ann');
    expect(screen.getByRole('table')).not.toHaveTextContent('bob');
  });

  it('waits for every namespace of a cluster that is listed by namespace', () => {
    selected = ['c', 'd'];
    allowed = { d: ['demo', 'kube-system'] };
    lists.Role = {
      ...answered(...lists.Role.items!),
      isFetching: true,
    } as List;
    lists.ClusterRole = answered();
    lists.ClusterRoleBinding = answered();
    lists.RoleBinding = answered(inCluster('c', 'ann'), inCluster('d', 'bob'));
    const page = render(<PrincipalsPage />);
    expect(screen.getByRole('status')).toHaveTextContent('Still loading d');
    expect(screen.getByRole('table')).not.toHaveTextContent('bob');

    // Once it has finished, a refetch does not hide the cluster again.
    lists.Role = { ...lists.Role, isFetching: false } as List;
    page.rerender(<PrincipalsPage />);
    expect(screen.getByRole('table')).toHaveTextContent('bob');
    lists.Role = { ...lists.Role, isFetching: true } as List;
    page.rerender(<PrincipalsPage />);
    expect(screen.getByRole('table')).toHaveTextContent('bob');
  });

  it('marks only the cluster that refused a list as incomplete', () => {
    selected = ['c', 'd'];
    lists.Role = {
      ...answered(...lists.Role.items!),
      errors: [{ cluster: 'd' }],
      clusterResults: { c: {} },
    } as List;
    lists.ClusterRole = answered();
    lists.ClusterRoleBinding = answered();
    lists.RoleBinding = answered(inCluster('c', 'ann'), inCluster('d', 'bob'));
    render(<PrincipalsPage />);
    expect(screen.getByRole('alert')).toHaveTextContent('Could not list Roles in d');
    expect(annRow()).not.toHaveTextContent(/Unknown|At least/);
    expect(screen.getByRole('row', { name: /bob/ })).toHaveTextContent('Unknown');
  });

  it('E6 marks a cluster limited to some namespaces as incomplete', () => {
    selected = ['c'];
    allowed = { c: ['demo'] };
    render(<PrincipalsPage />);
    expect(screen.getByRole('alert')).toHaveTextContent('only the namespaces demo');
    expect(annRow()).toHaveTextContent('At least');
  });

  it('waits until every list has answered', () => {
    lists.Role = { items: null, errors: null };
    render(<PrincipalsPage />);
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
  });

  it('says what it could not read, and shows the rest', () => {
    lists.Role = forbidden;
    lists.ClusterRoleBinding = forbidden;
    render(<PrincipalsPage />);
    expect(screen.getByRole('alert')).toHaveTextContent('Roles, ClusterRoleBindings');
    // ann is in system:authenticated, and nothing is known about the role.
    expect(annRow()).toHaveTextContent('Unknown');
  });
});
