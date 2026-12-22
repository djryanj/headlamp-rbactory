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
import { download } from '../download';
import AccessAuditPage from './AccessAuditPage';

interface List {
  items: unknown[] | null;
  errors: unknown[] | null;
}
let lists: Record<'Role' | 'ClusterRole' | 'RoleBinding' | 'ClusterRoleBinding', List>;

let selected: string[];
let allowed: Record<string, string[]>;

vi.mock('../download', () => ({ download: vi.fn() }));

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

  it('says when the resource is in the core group, or in no role', async () => {
    await ask();
    const group = screen.getByRole('textbox', { name: 'API group' });
    await userEvent.type(group, 'apps');
    expect(screen.getByText(/Also named in the API group core/)).toBeInTheDocument();
    await userEvent.type(resource(), 'x');
    expect(screen.getByText('No role names this resource in this group')).toBeInTheDocument();
  });

  it('forgets a suggested group when another resource is typed', async () => {
    lists.ClusterRole = list(
      object('ClusterRole', 'd', undefined, {
        rules: [{ apiGroups: ['apps'], resources: ['deployments'], verbs: ['get'] }],
      })
    );
    await ask('deploy');
    await userEvent.click(screen.getByRole('option', { name: 'deployments (apps)' }));
    const group = screen.getByRole('textbox', { name: 'API group' });
    expect(group).toHaveValue('apps');
    await userEvent.clear(resource());
    expect(group).toHaveValue('');
  });

  it('says what a * limited to names does not include', async () => {
    lists.Role = list(
      object('Role', 'secrets', 'demo', {
        rules: [{ apiGroups: [''], resources: ['secrets'], verbs: ['*'], resourceNames: ['one'] }],
      })
    );
    await ask();
    expect(annRow()).toHaveTextContent('any verb except create and deletecollection');
  });

  it('E6 says which namespaces it is limited to', async () => {
    selected = ['c'];
    allowed = { c: ['demo'] };
    await ask();
    expect(screen.getAllByRole('alert')[0]).toHaveTextContent(/only the namespaces demo/);
    expect(annRow()).toHaveTextContent('At least');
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
    expect(screen.getByRole('alert')).toHaveTextContent('demo/b (Role secrets)');
    expect(screen.getByRole('alert')).toHaveTextContent(/may be incomplete/);
  });

  it('says which lists it could not read', async () => {
    lists.ClusterRoleBinding = forbidden;
    await ask();
    expect(screen.getAllByRole('alert')[0]).toHaveTextContent('ClusterRoleBindings');
    expect(annRow()).toHaveTextContent('At least');
  });
});

describe('AccessAuditPage reports', () => {
  beforeEach(() => vi.mocked(download).mockClear());
  const click = (name: string) => userEvent.click(screen.getByRole('button', { name }));
  const saved = () => vi.mocked(download).mock.calls[0];

  it('offers the access report only once a resource is asked about', async () => {
    render(<AccessAuditPage />);
    expect(screen.getByRole('button', { name: 'Access report (Markdown)' })).toBeDisabled();
    await userEvent.type(resource(), 'secrets');
    await click('Access report (Markdown)');
    const [file, content, type] = saved();
    expect(file).toMatch(/^rbac-access-secrets-\d{4}-\d\d-\d\d\.md$/);
    expect(type).toBe('text/markdown');
    expect(content).toContain('User ann');
  });

  it('writes what it could not read into the file', async () => {
    lists.ClusterRoleBinding = forbidden;
    await ask();
    await click('Access report (CSV)');
    const [file, content, type] = saved();
    expect([file.endsWith('.csv'), type]).toEqual([true, 'text/csv']);
    expect(content).toContain('Could not list ClusterRoleBindings');
  });

  it('offers the sensitive-access report without a resource', async () => {
    render(<AccessAuditPage />);
    await click('Sensitive access report (Markdown)');
    const [file, content] = saved();
    expect(file).toMatch(/^rbac-sensitive-access-\d{4}-\d\d-\d\d\.md$/);
    expect(content).toContain('R04 · Read Secrets');
  });

  it('offers no report while roles are still loading', () => {
    lists.Role = { items: null, errors: null };
    render(<AccessAuditPage />);
    expect(screen.getByRole('button', { name: 'Sensitive access report (CSV)' })).toBeDisabled();
  });
});
