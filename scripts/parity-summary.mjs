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

// Tallies the Status column of docs/parity/FEATURES.md.
// Row format: | ID | Capability | Original | Headlamp port | Status | Evidence |
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const file = fileURLToPath(new URL('../docs/parity/FEATURES.md', import.meta.url));
const rows = readFileSync(file, 'utf8')
  .split('\n')
  .filter(line => /^\| [A-Z]\d+ \|/.test(line))
  .map(line => line.split('|').map(cell => cell.trim()));

const counts = new Map();
for (const cells of rows) {
  // cells[0] is empty (leading pipe); the status is the 5th data column.
  const status = cells[5].replace(/`/g, '');
  counts.set(status, (counts.get(status) ?? 0) + 1);
}

console.log(`${rows.length} rows`);
for (const [status, n] of [...counts].sort((a, b) => b[1] - a[1])) {
  console.log(`${String(n).padStart(4)}  ${status}`);
}
