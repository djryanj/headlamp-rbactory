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
import AccessAuditPage from './AccessAuditPage';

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

const resource = () => screen.getByRole('combobox', { name: 'Resource' });
const ask = async (text = 'secrets') => {
  const page = render(<AccessAuditPage />);
  await userEvent.type(resource(), text);
  return page;
};

describe('AccessAuditPage', () => {
  it('asks for a resource before showing anything', () => {
    render(<AccessAuditPage />);
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
    expect(screen.getByText('Enter a resource to see who can access it')).toBeInTheDocument();
  });

  it('shows who can, with verbs, the binding and role, the scope and the risk', async () => {
    await ask();
    const row = annRow();
    expect(row).toHaveTextContent('get');
    expect(row).toHaveTextContent('in namespace demo');
    expect(row).toHaveTextContent('Critical (sensitive)');
    expect(within(row).getByRole('link', { name: 'demo/secrets' })).toHaveAttribute(
      'href',
      'role/demo/secrets'
    );
    expect(within(row).getByRole('link', { name: 'demo/b' })).toBeInTheDocument();
    expect(screen.getByRole('row', { name: /system:masters/ })).toHaveTextContent('any verb (*)');
  });

  it('narrows the answer by namespace', async () => {
    await ask();
    await userEvent.type(screen.getByRole('textbox', { name: 'Namespace' }), 'other');
    expect(screen.getByRole('table')).not.toHaveTextContent('ann');
  });

  it('says which other API groups name the resource', async () => {
    lists.ClusterRole = list(
      object('ClusterRole', 'd', undefined, {
        rules: [{ apiGroups: ['apps'], resources: ['deployments'], verbs: ['get'] }],
      })
    );
    await ask('deployments');
    expect(screen.getByText(/Also named in the API group apps/)).toBeInTheDocument();
  });

  it('does not offer a namespace for a cluster-scoped resource', async () => {
    await ask('nodes');
    expect(screen.getByRole('textbox', { name: 'Namespace' })).toBeDisabled();
  });

  it('explains a rating on request', async () => {
    await ask();
    await userEvent.click(screen.getByRole('button', { name: 'Why is ann rated this way' }));
    const dialog = screen.getByRole('dialog', { name: 'User ann' });
    expect(
      within(dialog).getByRole('list', {
        name: 'From Role secrets, by binding b, in namespace demo',
      })
    ).toHaveTextContent('secrets get');
  });

  it('names the bindings whose role it could not read', async () => {
    lists.Role = list();
    await ask();
    expect(screen.getByRole('alert')).toHaveTextContent('b');
    expect(screen.getByRole('alert')).toHaveTextContent(/may be incomplete/);
  });

  it('says which lists it could not read', async () => {
    lists.ClusterRoleBinding = forbidden;
    await ask();
    expect(screen.getAllByRole('alert')[0]).toHaveTextContent('ClusterRoleBindings');
    expect(annRow()).toHaveTextContent('At least');
  });
});
