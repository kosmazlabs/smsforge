{{- $currentStage := include "sms-platform.stageNumber" .Values.global.activationStage | int -}}
{{- range $name, $component := .Values.components }}
{{- if $component.enabled }}
{{- $requiredStage := include "sms-platform.stageNumber" $component.activationStage | int -}}
{{- $replicas := 0 -}}
{{- if and (eq $.Values.global.siteRole "primary") (ge $currentStage $requiredStage) -}}
  {{- $replicas = ($component.replicas | int) -}}
{{- else if eq $.Values.global.siteRole "warm_standby" -}}
  {{- if eq $name "web" -}}
    {{- $replicas = ($.Values.warmStandby.webReplicas | int) -}}
  {{- else if eq $name "provider-gateway" -}}
    {{- $replicas = ($.Values.warmStandby.providerGatewayReplicas | int) -}}
  {{- end -}}
{{- end -}}
{{- if and (eq $name "provider-canary") (ne $currentStage $requiredStage) -}}
  {{- $replicas = 0 -}}
{{- end -}}
{{- $providerProjection := and $component.providerCredentials (gt $replicas 0) $.Values.global.externalSideEffectsEnabled -}}
{{- $payloadKeyProjection := and ($component.providerPayloadKey | default false) (not $component.providerCredentials) (gt $replicas 0) (eq $.Values.global.siteRole "primary") -}}
{{- $providerMaterialProjection := or $providerProjection $payloadKeyProjection -}}
{{- $webhookSigningProjection := and (eq $.Values.global.siteRole "primary") (eq $name "pipeline-webhook") (gt $replicas 0) -}}
{{- $outboxWorkerIdentity := and (eq $name "pipeline-outbox") (gt $replicas 0) -}}
{{- $standbyProvider := and (eq $.Values.global.siteRole "warm_standby") (eq $name "provider-gateway") (gt $replicas 0) -}}
{{- $image := index $.Values.images $component.image -}}
{{- if and (eq $name "media-gateway") (or (not $image) (not $image.repository)) }}
{{- /* Skip rendering the reserved zero-replica v2.0 media-gateway workload when no image is configured. */ -}}
{{- else }}
{{- printf "\n---\n" -}}
apiVersion: apps/v1
kind: Deployment
metadata:
  name: sms-platform-{{ $name }}
  labels:
    {{- include "sms-platform.labels" $ | nindent 4 }}
    app.kubernetes.io/component: {{ $name }}
spec:
  replicas: {{ $replicas }}
  revisionHistoryLimit: {{ $.Values.podDefaults.revisionHistoryLimit }}
  strategy:
    type: RollingUpdate
    rollingUpdate:
      maxUnavailable: 0
      maxSurge: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: {{ include "sms-platform.name" $ }}
      app.kubernetes.io/instance: {{ $.Release.Name }}
      app.kubernetes.io/component: {{ $name }}
  template:
    metadata:
      labels:
        app.kubernetes.io/name: {{ include "sms-platform.name" $ }}
        app.kubernetes.io/instance: {{ $.Release.Name }}
        app.kubernetes.io/component: {{ $name }}
        sms-platform.io/side-effect: {{ $component.sideEffect | quote }}
      annotations:
        checksum/runtime-config: {{ include (print $.Template.BasePath "/configmap.tpl") $ | sha256sum }}
        checksum/external-dependencies: {{ toJson $.Values.network.externalDependencies | sha256sum }}
        checksum/standby-database-secret-ref: {{ toJson $.Values.standbyDatabaseSecretRef | sha256sum }}
    spec:
      serviceAccountName: sms-platform-{{ $name }}
      automountServiceAccountToken: false
      enableServiceLinks: false
      terminationGracePeriodSeconds: {{ $.Values.global.terminationGracePeriodSeconds }}
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532
        seccompProfile:
          type: RuntimeDefault
      {{- with $.Values.global.imagePullSecrets }}
      imagePullSecrets:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      topologySpreadConstraints:
        - maxSkew: 1
          topologyKey: {{ $.Values.podDefaults.topologyKey }}
          whenUnsatisfiable: DoNotSchedule
          labelSelector:
            matchLabels:
              app.kubernetes.io/name: {{ include "sms-platform.name" $ }}
              app.kubernetes.io/instance: {{ $.Release.Name }}
              app.kubernetes.io/component: {{ $name }}
      affinity:
        podAntiAffinity:
          preferredDuringSchedulingIgnoredDuringExecution:
            - weight: 100
              podAffinityTerm:
                topologyKey: kubernetes.io/hostname
                labelSelector:
                  matchLabels:
                    app.kubernetes.io/name: {{ include "sms-platform.name" $ }}
                    app.kubernetes.io/instance: {{ $.Release.Name }}
                    app.kubernetes.io/component: {{ $name }}
      containers:
        - name: {{ $name }}
          image: {{ printf "%s@%s" $image.repository $image.digest | quote }}
          imagePullPolicy: {{ $.Values.global.imagePullPolicy }}
          command: {{ toJson $component.command }}
          args: {{ toJson $component.args }}
          securityContext:
            allowPrivilegeEscalation: false
            privileged: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          ports:
            - name: service
              containerPort: {{ $component.port }}
              protocol: TCP
          envFrom:
            {{- if and (eq $.Values.global.siteRole "primary") (gt $replicas 0) (ne $component.image "web") }}
            - secretRef:
                name: {{ required (printf "components.%s.runtimeSecretRef.name is required for an active backend workload" $name) $component.runtimeSecretRef.name }}
            {{- end }}
            - configMapRef:
                name: {{ include "sms-platform.name" $ }}-runtime
          env:
            - name: WORKER_MODE
              value: {{ $component.mode | quote }}
            - name: HTTP_ADDR
              value: {{ printf ":%v" $component.port | quote }}
            - name: RUNNING_IMAGE_DIGEST
              value: {{ $image.digest | quote }}
            - name: EXPECTED_IMAGE_DIGEST
              value: {{ $image.digest | quote }}
            {{- if eq $name "media-gateway" }}
            # This packaged workload is inventory-only until the reviewed
            # production composition root is wired in a later release.
            - name: DMD_MODE
              value: "disabled"
            {{- end }}
            {{- if $standbyProvider }}
            - name: PROVIDER_MODE
              value: "disabled"
            - name: DATABASE_URL
              valueFrom:
                secretKeyRef:
                  name: {{ required "warm standby dedicated database Secret reference is required" $.Values.standbyDatabaseSecretRef.name }}
                  key: {{ $.Values.standbyDatabaseSecretRef.key }}
            - name: OTEL_EXPORTER_OTLP_ENDPOINT
              valueFrom:
                secretKeyRef:
                  name: {{ required "warm standby OTel Secret reference is required" $.Values.network.externalDependencies.otel.secretRef.name }}
                  key: {{ $.Values.network.externalDependencies.otel.secretRef.key }}
            {{- end }}
            {{- if $outboxWorkerIdentity }}
            - name: OUTBOX_WORKER_INSTANCE_ID
              valueFrom:
                fieldRef:
                  apiVersion: v1
                  fieldPath: metadata.uid
            {{- end }}
            {{- if $providerMaterialProjection }}
            - name: PROVIDER_CREDENTIAL_REF
              valueFrom:
                secretKeyRef:
                  name: {{ required "provider credential Secret reference required when provider material processing is active" $.Values.providerCredentialsSecretRef.name }}
                  key: {{ $.Values.providerCredentialsSecretRef.key }}
            - name: PROVIDER_SECRET_DIRECTORY
              value: "/var/run/secrets/sms-platform/provider"
            {{- if and $providerProjection $.Values.providerCredentialsSecretRef.rootCAKey }}
            - name: PROVIDER_ROOT_CA_FILE
              value: {{ printf "/var/run/secrets/sms-platform/provider/%s" $.Values.providerCredentialsSecretRef.rootCAKey | quote }}
            {{- end }}
            {{- end }}
            {{- if $webhookSigningProjection }}
            - name: WEBHOOK_SECRET_DIRECTORY
              value: "/var/run/secrets/sms-platform/webhook"
            {{- end }}
          startupProbe:
            httpGet: {path: {{ $.Values.probes.startup.path }}, port: service}
            failureThreshold: {{ $.Values.probes.startup.failureThreshold }}
            periodSeconds: {{ $.Values.probes.startup.periodSeconds }}
          readinessProbe:
            httpGet: {path: {{ $.Values.probes.readiness.path }}, port: service}
            failureThreshold: {{ $.Values.probes.readiness.failureThreshold }}
            periodSeconds: {{ $.Values.probes.readiness.periodSeconds }}
          livenessProbe:
            httpGet: {path: {{ $.Values.probes.liveness.path }}, port: service}
            failureThreshold: {{ $.Values.probes.liveness.failureThreshold }}
            periodSeconds: {{ $.Values.probes.liveness.periodSeconds }}
          resources:
            {{- toYaml $.Values.podDefaults.resources | nindent 12 }}
          volumeMounts:
            - name: tmp
              mountPath: /tmp
            {{- if $providerMaterialProjection }}
            - name: provider-credentials
              mountPath: /var/run/secrets/sms-platform/provider
              readOnly: true
            {{- end }}
            {{- if $webhookSigningProjection }}
            - name: webhook-signing-keys
              mountPath: /var/run/secrets/sms-platform/webhook
              readOnly: true
            {{- end }}
            {{- if and (eq $component.image "web") (gt $replicas 0) }}
            - name: web-runtime-config
              mountPath: /usr/share/nginx/html/runtime-config.json
              subPath: runtime-config.json
              readOnly: true
            {{- end }}
      volumes:
        - name: tmp
          emptyDir:
            sizeLimit: {{ $.Values.podDefaults.tmpSizeLimit }}
        {{- if $providerMaterialProjection }}
        - name: provider-credentials
          secret:
            secretName: {{ required "provider credential Secret reference required when provider material processing is active" $.Values.providerCredentialsSecretRef.name }}
            defaultMode: 288
            {{- if $payloadKeyProjection }}
            items:
              - key: payload-aead-key
                path: payload-aead-key
            {{- end }}
        {{- end }}
        {{- if $webhookSigningProjection }}
        - name: webhook-signing-keys
          secret:
            secretName: {{ required "active pipeline-webhook signing Secret reference is required" $.Values.webhookSigningSecretRef.name }}
            defaultMode: 288
        {{- end }}
        {{- if and (eq $component.image "web") (gt $replicas 0) }}
        - name: web-runtime-config
          configMap:
            name: {{ required "external web runtime ConfigMap reference is required" $.Values.webRuntimeConfigMapRef.name }}
            items:
              - key: {{ $.Values.webRuntimeConfigMapRef.key }}
                path: runtime-config.json
        {{- end }}
{{- end }}
{{- end }}
{{- end }}
