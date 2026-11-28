{{- define "thoth-operator.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "thoth-operator.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- include "thoth-operator.name" . -}}
{{- end -}}
{{- end -}}

{{/* Cluster-scoped objects are named per release namespace so two releases never collide. */}}
{{- define "thoth-operator.clusterScopedName" -}}
{{- printf "%s-%s" (include "thoth-operator.fullname" .) .Release.Namespace | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "thoth-operator.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "thoth-operator.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "thoth-operator.selectorLabels" -}}
app.kubernetes.io/name: {{ include "thoth-operator.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "thoth-operator.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "thoth-operator.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/*
Namespaces the operator serves, comma separated. watchNamespaces wins; the legacy single
watchNamespace is still honoured; otherwise only the release namespace. rbac.clusterWide
serves every namespace and renders an empty list.
*/}}
{{- define "thoth-operator.servedNamespaces" -}}
{{- if .Values.rbac.clusterWide -}}
{{- else if .Values.watchNamespaces -}}
{{- join "," .Values.watchNamespaces -}}
{{- else if .Values.watchNamespace -}}
{{- .Values.watchNamespace -}}
{{- else -}}
{{- .Release.Namespace -}}
{{- end -}}
{{- end -}}
