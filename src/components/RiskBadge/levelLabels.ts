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

import type { SecurityLevel } from '../../rbac/types';

/**
 * English level names. Table column values are computed outside React, where the plugin library
 * offers no translator, so sorting and filtering use these.
 */
export const LEVEL_LABELS: Record<SecurityLevel, string> = {
  'critical-destructive': 'Critical (destructive)',
  'critical-sensitive': 'Critical (sensitive)',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  safe: 'No findings',
};
