{{- range $name, $component := .Values.components }}
{{- if $component.enabled }}
{{- printf "\n---\n" -}}
apiVersion: v1
kind: ServiceAccount
metadata:
  name: sms-platform-{{ $name }}
  labels:
    {{- include "sms-platform.labels" $ | nindent 4 }}
    app.kubernetes.io/component: {{ $name }}
automountServiceAccountToken: false
{{- end }}
{{- end }}
