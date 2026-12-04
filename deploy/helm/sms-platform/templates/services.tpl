{{- range $name, $component := .Values.components }}
{{- if $component.enabled }}
{{- printf "\n---\n" -}}
apiVersion: v1
kind: Service
metadata:
  name: sms-platform-{{ $name }}
  labels:
    {{- include "sms-platform.labels" $ | nindent 4 }}
    app.kubernetes.io/component: {{ $name }}
spec:
  type: ClusterIP
  selector:
    app.kubernetes.io/name: {{ include "sms-platform.name" $ }}
    app.kubernetes.io/instance: {{ $.Release.Name }}
    app.kubernetes.io/component: {{ $name }}
  ports:
    - name: service
      port: {{ $component.port }}
      targetPort: service
      protocol: TCP
{{- end }}
{{- end }}
