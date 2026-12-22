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

// From `kubectl api-resources, Kubernetes 1.36.4 with every alpha and beta API enabled`, as "group/resource".

export default {
  clusterScoped: [
    '/componentstatuses',
    '/namespaces',
    '/nodes',
    '/persistentvolumes',
    'admissionregistration.k8s.io/mutatingadmissionpolicies',
    'admissionregistration.k8s.io/mutatingadmissionpolicybindings',
    'admissionregistration.k8s.io/mutatingwebhookconfigurations',
    'admissionregistration.k8s.io/validatingadmissionpolicies',
    'admissionregistration.k8s.io/validatingadmissionpolicybindings',
    'admissionregistration.k8s.io/validatingwebhookconfigurations',
    'apiextensions.k8s.io/customresourcedefinitions',
    'apiregistration.k8s.io/apiservices',
    'authentication.k8s.io/selfsubjectreviews',
    'authentication.k8s.io/tokenreviews',
    'authorization.k8s.io/selfsubjectaccessreviews',
    'authorization.k8s.io/selfsubjectrulesreviews',
    'authorization.k8s.io/subjectaccessreviews',
    'certificates.k8s.io/certificatesigningrequests',
    'certificates.k8s.io/clustertrustbundles',
    'flowcontrol.apiserver.k8s.io/flowschemas',
    'flowcontrol.apiserver.k8s.io/prioritylevelconfigurations',
    'internal.apiserver.k8s.io/storageversions',
    'networking.k8s.io/ingressclasses',
    'networking.k8s.io/ipaddresses',
    'networking.k8s.io/servicecidrs',
    'node.k8s.io/runtimeclasses',
    'rbac.authorization.k8s.io/clusterrolebindings',
    'rbac.authorization.k8s.io/clusterroles',
    'resource.k8s.io/deviceclasses',
    'resource.k8s.io/devicetaintrules',
    'resource.k8s.io/resourcepoolstatusrequests',
    'resource.k8s.io/resourceslices',
    'scheduling.k8s.io/priorityclasses',
    'storage.k8s.io/csidrivers',
    'storage.k8s.io/csinodes',
    'storage.k8s.io/storageclasses',
    'storage.k8s.io/volumeattachments',
    'storage.k8s.io/volumeattributesclasses',
    'storagemigration.k8s.io/storageversionmigrations',
  ],
  namespaced: [
    '/bindings',
    '/configmaps',
    '/endpoints',
    '/events',
    '/limitranges',
    '/persistentvolumeclaims',
    '/pods',
    '/podtemplates',
    '/replicationcontrollers',
    '/resourcequotas',
    '/secrets',
    '/serviceaccounts',
    '/services',
    'apps/controllerrevisions',
    'apps/daemonsets',
    'apps/deployments',
    'apps/replicasets',
    'apps/statefulsets',
    'authorization.k8s.io/localsubjectaccessreviews',
    'autoscaling/horizontalpodautoscalers',
    'batch/cronjobs',
    'batch/jobs',
    'certificates.k8s.io/podcertificaterequests',
    'coordination.k8s.io/leasecandidates',
    'coordination.k8s.io/leases',
    'discovery.k8s.io/endpointslices',
    'events.k8s.io/events',
    'networking.k8s.io/ingresses',
    'networking.k8s.io/networkpolicies',
    'policy/poddisruptionbudgets',
    'rbac.authorization.k8s.io/rolebindings',
    'rbac.authorization.k8s.io/roles',
    'resource.k8s.io/resourceclaims',
    'resource.k8s.io/resourceclaimtemplates',
    'scheduling.k8s.io/podgroups',
    'scheduling.k8s.io/workloads',
    'storage.k8s.io/csistoragecapacities',
  ],
};
