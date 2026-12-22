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

import { K8s } from '@kinvolk/headlamp-plugin/lib';
import React from 'react';
import { ListResult, ListState, listState } from './listState';

/** The state of one useList() result across the selected clusters. */
export function useListState(list: ListResult): ListState {
  const clusters = K8s.useSelectedClusters();
  const selection = clusters.join();
  // The selection for which this list has finished at least once.
  const finished = React.useRef<string>();
  if (!list.isFetching && !list.isLoading && (list.items || list.errors?.length)) {
    finished.current = selection;
  }
  const byNamespace = clusters.filter(c => K8s.cluster.getAllowedNamespaces(c).length > 1);
  return listState(list, clusters, { byNamespace, settled: finished.current === selection });
}
