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
import { afterEach, describe, expect, it, vi } from 'vitest';
import { addRiskColumn } from './riskColumn';

vi.mock('@kinvolk/headlamp-plugin/lib', () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));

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
