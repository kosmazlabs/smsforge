apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: sms-platform-default-deny
  labels:
    {{- include "sms-platform.labels" . | nindent 4 }}
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: {{ include "sms-platform.name" . }}
      app.kubernetes.io/instance: {{ .Release.Name }}
  policyTypes: [Ingress, Egress]
  ingress: []
  egress: []
{{- $currentStage := include "sms-platform.stageNumber" .Values.global.activationStage | int -}}
{{- range $name, $component := .Values.components }}
{{- if $component.enabled }}
{{- $requiredStage := include "sms-platform.stageNumber" $component.activationStage | int -}}
{{- $active := and (eq $.Values.global.siteRole "primary") (ge $currentStage $requiredStage) -}}
{{- $standbyProvider := and (eq $.Values.global.siteRole "warm_standby") (eq $name "provider-gateway") (gt ($.Values.warmStandby.providerGatewayReplicas | int) 0) -}}
{{- if and (eq $name "provider-canary") (ne $currentStage $requiredStage) -}}
  {{- $active = false -}}
{{- end -}}
{{- printf "\n---\n" -}}
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: sms-platform-{{ $name }}-explicit
  labels:
    {{- include "sms-platform.labels" $ | nindent 4 }}
    app.kubernetes.io/component: {{ $name }}
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: {{ include "sms-platform.name" $ }}
      app.kubernetes.io/instance: {{ $.Release.Name }}
      app.kubernetes.io/component: {{ $name }}
  policyTypes: [Ingress, Egress]
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app.kubernetes.io/name: {{ include "sms-platform.name" $ }}
              app.kubernetes.io/instance: {{ $.Release.Name }}
      ports:
        - {protocol: TCP, port: {{ $component.port }}}
    {{- if and $component.publicIngress $active }}
    - from:
        - namespaceSelector:
            matchLabels:
              {{- toYaml $.Values.network.ingressController.namespaceLabels | nindent 14 }}
          podSelector:
            matchLabels:
              {{- toYaml $.Values.network.ingressController.podLabels | nindent 14 }}
      ports:
        - {protocol: TCP, port: {{ $component.port }}}
    {{- end }}
  {{- if eq $name "media-gateway" }}
  # No media-gateway Pod is permitted by this release. Preserve an explicit
  # zero-egress contract even if a selector-matching Pod is injected.
  egress: []
  {{- else }}
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              {{- toYaml $.Values.network.dns.namespaceLabels | nindent 14 }}
          podSelector:
            matchLabels:
              {{- toYaml $.Values.network.dns.podLabels | nindent 14 }}
      ports:
        - {protocol: UDP, port: 53}
        - {protocol: TCP, port: 53}
    {{- range $dependencyName := $component.dependencies }}
    {{- $dependency := index $.Values.network.externalDependencies $dependencyName }}
    {{- $primaryDependency := and $active (or (ne $dependencyName "allowedGateway") (and $.Values.global.externalSideEffectsEnabled $component.sideEffect)) -}}
    {{- $standbyDependency := and $standbyProvider (has $dependencyName (list "database" "otel")) -}}
    {{- if or $primaryDependency $standbyDependency }}
    - to:
        {{- range $cidr := $dependency.cidrs }}
        - ipBlock: {cidr: {{ $cidr | quote }}}
        {{- end }}
      ports:
        {{- range $port := $dependency.ports }}
        - {protocol: TCP, port: {{ $port }}}
        {{- end }}
    {{- end }}
    {{- end }}
  {{- end }}
{{- end }}
{{- end }}
