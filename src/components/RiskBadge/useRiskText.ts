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

import { useTranslation } from '@kinvolk/headlamp-plugin/lib';
import type { RuleId, SecurityLevel } from '../../rbac/types';
import { LEVEL_LABELS } from './levelLabels';

/** Translated names and reasons. Literal t() calls so that extraction finds them. */
export function useRiskText() {
  const { t } = useTranslation();
  const levels: Record<SecurityLevel, string> = {
    'critical-destructive': t('Critical (destructive)') || LEVEL_LABELS['critical-destructive'],
    'critical-sensitive': t('Critical (sensitive)') || LEVEL_LABELS['critical-sensitive'],
    high: t('High') || LEVEL_LABELS.high,
    medium: t('Medium') || LEVEL_LABELS.medium,
    low: t('Low') || LEVEL_LABELS.low,
    safe: t('No findings') || LEVEL_LABELS.safe,
  };
  // The rules of docs/security-analysis-rules.md. Keys cannot contain ':' or '.'.
  const rules: Record<RuleId, [title: string, reason: string]> = {
    R01: [t('Full control'), t('Every permission there is, including ones added later')],
    R02: [
      t('Kubelet API access'),
      t('Allows running commands in every pod on a node, bypassing audit and admission control'),
    ],
    R03: [
      t('Impersonate users or groups'),
      t('The holder can act as anyone, including a superuser'),
    ],
    R04: [
      t('Read Secrets'),
      t(
        'get, list and watch reveal contents, and writing or deleting a collection returns the Secrets'
      ),
    ],
    R05: [t('Issue ServiceAccount tokens'), t('Gives a credential for an existing ServiceAccount')],
    R06: [
      t('Run workloads'),
      t('A pod can mount Secrets of its namespace and run as any of its ServiceAccounts'),
    ],
    R07: [t('Enter running pods'), t('Commands run with the identity and data of the pod')],
    R08: [t('Impersonate other identities'), t('The holder gains the rights of that identity')],
    R09: [t('Bind roles'), t('Bypasses the check that stops granting rights you do not have')],
    R10: [t('Escalate roles'), t('Bypasses the check that stops adding rights you do not have')],
    R11: [t('Change RBAC'), t('The holder can hand their own rights to others')],
    R12: [t('Approve certificate requests'), t('One half of issuing client certificates')],
    R13: [t('Create PersistentVolumes'), t('A hostPath volume reaches the filesystem of a node')],
    R14: [
      t('Control admission'),
      t('Can weaken security controls, or read and change objects as they are admitted'),
    ],
    R15: [t('Wildcard grant'), t('Also grants whatever is added later')],
    R16: [t('Irreversible deletion'), t('Takes data or dependent objects with it')],
    R17: [t('Delete objects'), t('Removes objects, which can be recreated from their manifests')],
    R18: [
      t('Change Namespaces'),
      t('Namespace labels drive Pod Security admission and network policy'),
    ],
    R19: [
      t('Reach workloads over the network'),
      t('Reaches ports that network policy may otherwise protect'),
    ],
    R20: [t('Read ConfigMaps'), t('Configuration sometimes holds credentials by mistake')],
    R21: [t('Change objects'), t('Changes the state of the cluster')],
    R22: [t('Read'), t('Reads data that is not secret')],
    R23: [t('Reviews that store nothing'), t('Asks a question and changes nothing')],
    R24: [t('Non-resource URLs'), t('Reaches API server paths that are not Kubernetes objects')],
    R25: [t('Sign certificate requests'), t('The other half of issuing client certificates')],
    R26: [
      t('Constrained impersonation'),
      t('The holder can act as another identity, within the actions allowed'),
    ],
    R27: [
      t('Redirect an API group'),
      t('Sends requests for an API group, and what is in them, to a chosen service'),
    ],
    R28: [
      t('Actions while impersonating'),
      t(
        'Says what may be done while impersonating, and needs an identity permission to take effect'
      ),
    ],
    C1: [t('Grant any role to anyone'), t('Can bind the cluster-admin role in this scope')],
    C2: [
      t('Write any permission into a role'),
      t('Can change a role that is already bound, with no limit'),
    ],
    C3: [t('Mint client certificates'), t('Can issue a certificate for almost any user or group')],
    B01: [
      t('Anyone, without signing in'),
      t('Anyone who can reach the API server gets these permissions'),
    ],
    B02: [
      t('Every signed-in user'),
      t('Everyone who can sign in to the cluster gets these permissions'),
    ],
    B03: [
      t('Many ServiceAccounts'),
      t('Every ServiceAccount of the cluster or of a namespace gets these permissions'),
    ],
    B04: [
      t('Superuser group, bypasses RBAC'),
      // The group name holds ':', which a translation key cannot.
      t(
        'Kubernetes lets members of {{group}} do anything without checking RBAC, so removing or changing bindings does not limit them',
        { group: 'system:masters' }
      ),
    ],
    B06: [
      t('Literal * in a subject name'),
      t('Probably a mistake, because names are compared literally and * is not a wildcard'),
    ],
  };
  const scope = (namespace: string | undefined) =>
    namespace ? t('in namespace {{namespace}}', { namespace }) : t('cluster-wide');
  return {
    levels,
    rules,
    scope,
    unknownLabel: t('Unknown'),
    atLeast: (level: SecurityLevel) => t('At least {{level}}', { level: levels[level] }),
  };
}
