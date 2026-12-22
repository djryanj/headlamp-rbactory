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
import { analyzeRole } from '../../rbac/analysis/analyze';
import SecuritySection, { PrincipalFindings } from './SecuritySection';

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

const finding = (id: string) => screen.getByRole('listitem', { name: new RegExp(`^${id} `) });
const role = (extra: object) => <SecuritySection resource={{ ...clusterRole, ...extra }} />;

describe('SecuritySection', () => {
  it('renders nothing for other kinds, or before the resource has loaded', () => {
    expect(render(<SecuritySection resource={{ kind: 'Pod' }} />).container).toBeEmptyDOMElement();
    expect(render(<SecuritySection resource={null} />).container).toBeEmptyDOMElement();
  });

  it('E1 gives each finding its rule ID, title, level and reason, highest first', () => {
    render(<SecuritySection resource={clusterRole} />);
    expect(screen.getAllByRole('listitem').map(i => i.getAttribute('aria-label'))).toEqual([
      'R04 Read Secrets',
      'R17 Delete objects',
    ]);
    expect(finding('R04')).toHaveTextContent('Critical (sensitive)');
    expect(finding('R04')).toHaveTextContent('list and watch reveal contents');
    expect(finding('R04')).toHaveTextContent('secrets get, list');
  });

  it('E2 shows the rules behind a finding on request', async () => {
    render(<SecuritySection resource={clusterRole} />);
    const toggle = within(finding('R17')).getByRole('button', { name: 'Show matching rules (1)' });
    await userEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    const rows = within(finding('R17')).getAllByRole('row');
    expect(rows).toHaveLength(2);
    expect(rows[1]).toHaveTextContent('apps');
  });

  it('E2 shows non-resource URL rules', async () => {
    render(role({ rules: [{ nonResourceURLs: ['/logs/*'], verbs: ['get'] }] }));
    await userEvent.click(screen.getByRole('button', { name: 'Show matching rules (1)' }));
    expect(screen.getAllByRole('row')[1]).toHaveTextContent('/logs/*');
  });

  it('calls a "*" non-resource URL a URL, not a resource', () => {
    render(role({ rules: [{ nonResourceURLs: ['*'], verbs: ['*'] }] }));
    expect(finding('R24')).toHaveTextContent('any URL path (*)');
    expect(finding('R24')).not.toHaveTextContent('any resource');
  });

  it('spells out a wildcard', () => {
    render(role({ rules: [{ apiGroups: ['*'], resources: ['*'], verbs: ['*'] }] }));
    expect(finding('R01')).toHaveTextContent(/any resource \(\*\)\s*any verb \(\*\)/);
  });

  it('says when a lower level is because the objects are named', () => {
    const named = [
      { apiGroups: [''], resources: ['pods/exec'], resourceNames: ['a'], verbs: ['create'] },
    ];
    render(role({ kind: 'Role', rules: named }));
    expect(finding('R07')).toHaveTextContent('Medium');
    expect(finding('R07')).toHaveTextContent('Limited to named objects');
  });

  it('E5 says what no findings does not mean', () => {
    render(role({ kind: 'Role', rules: [] }));
    expect(screen.getByText(/not every risk is checked/)).toBeInTheDocument();
    expect(screen.queryByRole('listitem')).not.toBeInTheDocument();
  });

  it('E3 separates binding and role findings, with the scope', () => {
    render(<SecuritySection resource={binding('RoleBinding')} />);
    const fromBinding = screen.getByRole('list', {
      name: 'From this binding, in namespace demo',
    });
    const fromRole = screen.getByRole('list', { name: 'From ClusterRole ops, in namespace demo' });
    expect(within(fromBinding).getByRole('listitem')).toHaveTextContent(
      'Group:system:authenticated'
    );
    expect(within(fromRole).getAllByRole('listitem')).toHaveLength(2);
  });

  it('E4 says when the role of a binding cannot be read', () => {
    render(<SecuritySection resource={binding('ClusterRoleBinding', 'gone')} />);
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Role not found or not readable (ClusterRole gone)'
    );
  });
});

describe('PrincipalFindings', () => {
  const principal = (grants: object[], extra: object = {}) =>
    ({
      kind: 'User',
      name: 'ann',
      grants,
      ownFindings: [],
      combinations: [],
      rating: { complete: true },
      ...extra,
    } as any);
  const grant = (name: string, extra: object = {}) => ({
    binding: { kind: 'ClusterRoleBinding', name: `${name}-binding` },
    role: { kind: 'ClusterRole', name },
    findings: analyzeRole({ kind: 'ClusterRole', rules }),
    ...extra,
  });

  it('E3 explains each grant with its binding, group and scope', () => {
    render(
      <PrincipalFindings
        principal={principal([
          grant('a'),
          grant('b', { namespace: 'demo', via: 'system:authenticated' }),
        ])}
      />
    );
    screen.getByRole('list', { name: 'From ClusterRole a, by binding a-binding, cluster-wide' });
    screen.getByRole('list', {
      name: 'From ClusterRole b, by binding b-binding, in namespace demo, through group system:authenticated',
    });
  });

  it('P6 says the rating comes from the group itself, not from a role or binding', () => {
    const b04 = {
      id: 'B04',
      level: 'critical-destructive',
      namedOnly: false,
      permissions: {},
      rules: [],
      subjects: ['Group:system:masters'],
    };
    render(<PrincipalFindings principal={principal([], { ownFindings: [b04] })} />);
    const list = screen.getByRole('list', {
      name: 'From the group itself, not from any role or binding',
    });
    expect(list).toHaveTextContent('without checking RBAC');
    expect(list).toHaveTextContent('removing or changing bindings does not limit them');
    expect(screen.queryByText(/No findings/)).not.toBeInTheDocument();
  });

  it('P7 explains findings about who is covered', () => {
    const b02 = {
      id: 'B02',
      level: 'high',
      namedOnly: false,
      permissions: {},
      rules: [],
      subjects: ['Group:system:authenticated'],
    };
    render(<PrincipalFindings principal={principal([grant('a')], { ownFindings: [b02] })} />);
    const list = screen.getByRole('list', { name: 'Because of who this covers' });
    expect(list).toHaveTextContent('Everyone who can sign in');
  });

  it('E3 names where a combination comes from', () => {
    const c1 = {
      id: 'C1',
      level: 'critical-destructive',
      namedOnly: false,
      permissions: {},
      rules: [],
    };
    const sources = [grant('a'), grant('b')];
    render(
      <PrincipalFindings
        principal={principal(sources, { combinations: [{ findings: [c1], sources }] })}
      />
    );
    screen.getByRole('list', {
      name: 'Combined permissions, cluster-wide, from ClusterRole a by binding a-binding, ClusterRole b by binding b-binding',
    });
  });

  it('E4 names the role that could not be read', () => {
    const missing = {
      binding: { kind: 'RoleBinding', name: 'b', roleRef: { kind: 'Role', name: 'gone' } },
      namespace: 'demo',
      findings: [],
    };
    render(<PrincipalFindings principal={principal([missing], { rating: { complete: false } })} />);
    expect(screen.getByRole('alert')).toHaveTextContent('Role gone by binding b');
  });

  it('lists the grant that decides the rating first', () => {
    const low = grant('low', {
      findings: analyzeRole({
        kind: 'ClusterRole',
        rules: [{ apiGroups: [''], resources: ['pods'], verbs: ['get'] }],
      }),
    });
    render(<PrincipalFindings principal={principal([low, grant('high')])} />);
    expect(screen.getAllByRole('list')[0]).toHaveAccessibleName(/ClusterRole high/);
  });

  it('shows combinations, and says when a role is missing', () => {
    const combination = {
      sources: [],
      findings: [
        { id: 'C1', level: 'critical-destructive', namedOnly: false, permissions: {}, rules: [] },
      ],
    };
    render(
      <PrincipalFindings
        principal={principal([grant('gone', { role: undefined, findings: [] })], {
          combinations: [combination],
          rating: { complete: false },
        })}
      />
    );
    expect(screen.getByRole('list', { name: /^Combined permissions, cluster-wide/ })).toBeVisible();
    expect(screen.getByRole('alert')).toHaveTextContent('may be too low');
  });
});
