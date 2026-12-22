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

import { describe, expect, it } from 'vitest';
import type { AccessGrant } from '../types';
import { analyzeResourceAccessSecurity } from './resourceAccessAnalysis';

const grant = (
  name: string,
  verbs: string[],
  extra: Partial<AccessGrant> & { kind?: string } = {}
): AccessGrant => ({
  principal: { kind: extra.kind ?? 'User', name },
  scope: extra.scope ?? 'namespace',
  verbs,
});
const pod = { kind: 'Pod', name: 'web' };
const secret = { kind: 'Secret', name: 'db' };
const types = (resource: typeof pod, grants: AccessGrant[]) =>
  analyzeResourceAccessSecurity(resource, grants).map(i => i.details.type);

describe('analyzeResourceAccessSecurity', () => {
  it('finds nothing without grants, or for a reader of an ordinary resource', () => {
    expect(types(pod, [])).toEqual([]);
    expect(types(pod, [grant('ann', ['get'])])).toEqual([]);
  });

  it('flags access by the public groups, naming the widest audience', () => {
    const [issue] = analyzeResourceAccessSecurity(pod, [
      grant('system:authenticated', ['get'], { kind: 'Group' }),
      grant('system:unauthenticated', ['get'], { kind: 'Group' }),
    ]);
    expect(issue.severity).toBe('critical-destructive');
    expect(issue.description).toBe(
      'This Pod is accessible to unauthenticated users, a critical security risk.'
    );
    expect(issue.details).toMatchObject({
      type: 'public-resource-access',
      groupNames: ['system:authenticated', 'system:unauthenticated'],
    });
  });

  it('counts only writers of a sensitive resource once anyone can write', () => {
    const [issue] = analyzeResourceAccessSecurity(secret, [
      grant('ann', ['get']),
      grant('bob', ['update']),
    ]);
    expect(issue.severity).toBe('critical-sensitive');
    expect(issue.details).toMatchObject({
      type: 'sensitive-resource-exposure',
      principalCount: 1,
      hasReadAccess: true,
      hasWriteAccess: true,
      principals: ['User:bob'],
    });
  });

  it('reports delete and wildcard access', () => {
    expect(types(pod, [grant('ann', ['*'])])).toEqual([
      'unrestricted-delete-access',
      'wildcard-resource-access',
    ]);
  });

  it('needs more than five writers before calling write access excessive', () => {
    const writers = (n: number) => Array.from({ length: n }, (_, i) => grant(`u${i}`, ['patch']));
    expect(types(pod, writers(5))).toEqual([]);
    expect(types(pod, writers(6))).toEqual(['excessive-access']);
  });

  it('notes when more principals have cluster-wide than namespaced access', () => {
    const [issue] = analyzeResourceAccessSecurity(pod, [
      grant('ann', ['get'], { scope: 'cluster' }),
    ]);
    expect(issue.severity).toBe('medium');
    expect(issue.details).toMatchObject({ type: 'cluster-wide-resource-access' });
  });
});
