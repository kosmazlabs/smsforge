{{- range $name, $component := .Values.components }}
{{- if and $component.enabled (gt (int $component.replicas) 1) }}
{{- printf "\n---\n" -}}
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: sms-platform-{{ $name }}
  labels:
    {{- include "sms-platform.labels" $ | nindent 4 }}
    app.kubernetes.io/component: {{ $name }}
spec:
  maxUnavailable: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: {{ include "sms-platform.name" $ }}
      app.kubernetes.io/instance: {{ $.Release.Name }}
      app.kubernetes.io/component: {{ $name }}
{{- end }}
{{- end }}
