{{- define "sms-platform.name" -}}sms-platform{{- end -}}

{{- define "sms-platform.labels" -}}
app.kubernetes.io/name: {{ include "sms-platform.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/version: {{ .Chart.Version | quote }}
sms-platform.io/site-role: {{ .Values.global.siteRole | quote }}
{{- end -}}

{{- define "sms-platform.stageNumber" -}}
{{- if eq . "standby" -}}0
{{- else if eq . "database" -}}1
{{- else if eq . "api" -}}2
{{- else if eq . "provider-canary" -}}3
{{- else if eq . "provider" -}}4
{{- else if eq . "async" -}}5
{{- else -}}-1
{{- end -}}
{{- end -}}

{{- define "sms-platform.dependencyEnv" -}}
{{- if eq . "database" -}}DATABASE_URL
{{- else if eq . "redis" -}}REDIS_URL
{{- else if eq . "redpanda" -}}REDPANDA_BROKERS
{{- else if eq . "clickhouse" -}}CLICKHOUSE_DSN
{{- else if eq . "s3" -}}S3_CONFIG_JSON
{{- else if eq . "otel" -}}OTEL_EXPORTER_OTLP_ENDPOINT
{{- else if eq . "epochAuthority" -}}DEPLOYMENT_EPOCH_AUTHORITY
{{- else -}}IGNORED_NON_SECRET_DEPENDENCY
{{- end -}}
{{- end -}}
