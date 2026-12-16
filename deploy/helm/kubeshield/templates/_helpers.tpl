{{- define "kubeshield.name" -}}
{{- if contains "kubeshield" .Release.Name }}{{ .Release.Name | trunc 52 | trimSuffix "-" }}{{ else }}{{ printf "%s-kubeshield" .Release.Name | trunc 52 | trimSuffix "-" }}{{ end -}}
{{- end -}}
{{- define "kubeshield.selector" -}}
app.kubernetes.io/name: kubeshield
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "kubeshield.labels" -}}
{{ include "kubeshield.selector" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}
{{- define "kubeshield.secretName" -}}
{{- .Values.auth.existingSecret | default (printf "%s-admin" (include "kubeshield.name" .)) -}}
{{- end -}}
