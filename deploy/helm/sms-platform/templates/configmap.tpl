apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ include "sms-platform.name" . }}-runtime
  labels:
    {{- include "sms-platform.labels" . | nindent 4 }}
data:
  APP_ENV: {{ .Values.global.environment | quote }}
  APP_VERSION: {{ .Values.global.appVersion | quote }}
  SITE_ROLE: {{ .Values.global.siteRole | quote }}
  SITE_ID: {{ .Values.global.siteID | quote }}
  DEPLOYMENT_ID: {{ .Values.global.deploymentID | quote }}
  DEPLOYMENT_EPOCH: {{ .Values.global.deploymentEpoch | quote }}
  EXPECTED_MIGRATION_VERSION: {{ .Values.global.expectedMigrationVersion | quote }}
  EXPECTED_RLS_MIGRATION_CHECKSUM: {{ .Values.global.expectedRLSMigrationChecksum | quote }}
  JURISDICTION_PROFILE: {{ .Values.global.jurisdictionProfile | quote }}
  ACTIVATION_STAGE: {{ .Values.global.activationStage | quote }}
  EXTERNAL_SIDE_EFFECTS_ENABLED: {{ .Values.global.externalSideEffectsEnabled | quote }}
  REAL_SEND_ENABLED: {{ .Values.global.externalSideEffectsEnabled | quote }}
  GLOBAL_KILL_SWITCH: {{ .Values.global.globalKillSwitch | quote }}
  PROVIDER_KILL_SWITCH: {{ .Values.global.providerKillSwitch | quote }}
  OTEL_TRACES_SAMPLER_ARG: {{ .Values.global.telemetryTraceSampleRatio | quote }}
  OTEL_METRIC_EXPORT_INTERVAL: {{ .Values.global.telemetryMetricExportIntervalMilliseconds | quote }}
