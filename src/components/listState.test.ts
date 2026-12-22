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

// The shapes below were captured from Headlamp with three clusters selected.

import { describe, expect, it } from 'vitest';
import { listState } from './listState';

const clusters = ['a', 'b', 'c'];
const state = (list: object) => {
  const { pending, failed } = listState(list as any, clusters);
  return { pending: [...pending], failed: [...failed] };
};
const forbidden = { cluster: 'c', status: 403 };

describe('listState', () => {
  it('waits for a cluster that has not answered, although isLoading is false', () => {
    expect(
      state({
        items: [],
        errors: [forbidden],
        isLoading: false,
        isFetching: true,
        clusterResults: { a: {} },
      })
    ).toEqual({ pending: ['b'], failed: ['c'] });
  });

  it('is done when every cluster has data or an error', () => {
    expect(
      state({
        items: [],
        errors: [forbidden],
        isFetching: false,
        clusterResults: { a: {}, b: {} },
      })
    ).toEqual({ pending: [], failed: ['c'] });
  });

  it('does not take a background refetch for loading', () => {
    expect(
      state({ items: [], errors: null, isFetching: true, clusterResults: { a: {}, b: {}, c: {} } })
    ).toEqual({ pending: [], failed: [] });
  });

  it('does not wait for ever when nothing more is being fetched', () => {
    expect(state({ items: [], errors: null, isFetching: false, clusterResults: {} })).toEqual({
      pending: [],
      failed: ['a', 'b', 'c'],
    });
  });

  it('applies an error without a cluster to all of them', () => {
    expect(state({ items: null, errors: [{}] }).failed).toEqual(clusters);
  });

  it('works without per-cluster information', () => {
    const one = (list: object) => [...listState(list as any, []).pending];
    expect(one({ items: null, errors: null })).toEqual([undefined]);
    expect(one({ items: [], errors: null })).toEqual([]);
    expect([...listState({ items: null, errors: [{}] } as any, []).failed]).toEqual([undefined]);
  });
});

// A cluster limited to namespaces is listed once per namespace, but reports one result, so an
// answered cluster may still be waiting for some of them.
describe('listState with allowed namespaces', () => {
  const busy = { items: [], errors: null, isFetching: true, clusterResults: { a: {}, b: {} } };
  const pending = (list: object, byNamespace: string[], settled: boolean) => [
    ...listState(list as any, ['a', 'b'], { byNamespace, settled }).pending,
  ];

  it('waits for the cluster until the list has finished once', () => {
    expect(pending(busy, ['b'], false)).toEqual(['b']);
    expect(pending({ ...busy, errors: [{ cluster: 'b' }] }, ['b'], false)).toEqual(['b']);
  });

  it('does not take a later refetch for loading', () => {
    expect(pending(busy, ['b'], true)).toEqual([]);
  });

  it('does not wait once nothing is being fetched', () => {
    expect(pending({ ...busy, isFetching: false }, ['b'], false)).toEqual([]);
  });
});
