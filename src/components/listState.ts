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

// Which clusters a Headlamp list has answered for.

/** The parts of a useList() result that are read here. */
export interface ListResult {
  items: unknown[] | null;
  errors?: { cluster?: string }[] | null;
  isLoading?: boolean;
  isFetching?: boolean;
  /** Only the clusters that returned data. */
  clusterResults?: Record<string, unknown>;
}

export interface ListState {
  /** Clusters that have not answered yet. `undefined` stands for all, when not told apart. */
  pending: Set<string | undefined>;
  /** Clusters whose list was refused or failed. */
  failed: Set<string | undefined>;
}

export interface Listing {
  /** Clusters listed one namespace at a time, so with more than one request each. */
  byNamespace?: string[];
  /** Whether the list has finished at least once. */
  settled?: boolean;
}

/**
 * With several clusters, Headlamp returns what has arrived while `isLoading` is already false, so
 * each selected cluster has to be looked for.
 */
export function listState(
  list: ListResult,
  clusters: string[],
  { byNamespace = [], settled = false }: Listing = {}
): ListState {
  const pending = new Set<string | undefined>();
  const failed = new Set<string | undefined>();
  const errors = list.errors ?? [];
  const busy = !!(list.isFetching || list.isLoading);

  for (const error of errors) {
    if (error.cluster) failed.add(error.cluster);
    else (clusters.length ? clusters : [undefined]).forEach(c => failed.add(c));
  }
  if (!clusters.length || !list.clusterResults) {
    if (!list.items && !errors.length) pending.add(undefined);
    return { pending, failed };
  }
  for (const cluster of clusters) {
    if (cluster in list.clusterResults || failed.has(cluster)) continue;
    // Not fetching and no answer: do not wait for ever.
    (busy ? pending : failed).add(cluster);
  }
  // Headlamp keeps one result per cluster, so one namespace answering looks like all of them.
  if (busy && !settled) {
    byNamespace.filter(c => clusters.includes(c)).forEach(c => pending.add(c));
  }
  return { pending, failed };
}
