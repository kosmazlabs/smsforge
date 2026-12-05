{{- $stages := list "standby" "database" "api" "provider-canary" "provider" "async" -}}
{{- if not (has .Values.global.activationStage $stages) -}}
{{- fail "global.activationStage must follow standby|database|api|provider-canary|provider|async" -}}
{{- end -}}
{{- if not (has .Values.global.siteRole (list "primary" "warm_standby" "restore")) -}}
{{- fail "global.siteRole must be primary, warm_standby, or restore" -}}
{{- end -}}
{{- if and (eq .Values.global.siteRole "primary") (ne .Values.global.environment "production-primary") -}}
{{- fail "primary siteRole requires production-primary environment" -}}
{{- end -}}
{{- if and (eq .Values.global.siteRole "warm_standby") (ne .Values.global.environment "production-dr") -}}
{{- fail "warm_standby siteRole requires production-dr environment" -}}
{{- end -}}
{{- if and (eq .Values.global.siteRole "restore") (ne .Values.global.environment "restore") -}}
{{- fail "restore siteRole requires restore environment" -}}
{{- end -}}
{{- $_ := required "global.siteID is required" .Values.global.siteID -}}
{{- $_ = required "global.deploymentID is required" .Values.global.deploymentID -}}
{{- $_ = required "global.deploymentEpoch is required" .Values.global.deploymentEpoch -}}
{{- $_ = required "global.appVersion is required" .Values.global.appVersion -}}
{{- $_ = required "global.expectedMigrationVersion is required" .Values.global.expectedMigrationVersion -}}
{{- $_ = required "global.expectedRLSMigrationChecksum is required" .Values.global.expectedRLSMigrationChecksum -}}
{{- if or (lt (.Values.global.telemetryTraceSampleRatio | float64) 0.0) (gt (.Values.global.telemetryTraceSampleRatio | float64) 1.0) -}}
{{- fail "global.telemetryTraceSampleRatio must be between 0 and 1" -}}
{{- end -}}
{{- if or (lt (.Values.global.telemetryMetricExportIntervalMilliseconds | int) 1000) (gt (.Values.global.telemetryMetricExportIntervalMilliseconds | int) 300000) -}}
{{- fail "global.telemetryMetricExportIntervalMilliseconds must be between 1000 and 300000" -}}
{{- end -}}
{{- if not (regexMatch "^[0-9]{14}$" .Values.global.expectedMigrationVersion) -}}
{{- fail "global.expectedMigrationVersion must be a 14 digit migration version" -}}
{{- end -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" .Values.global.expectedRLSMigrationChecksum) -}}
{{- fail "global.expectedRLSMigrationChecksum must be sha256" -}}
{{- end -}}
{{- if not (has .Values.global.jurisdictionProfile (list "INTL" "TR")) -}}
{{- fail "jurisdictionProfile must be INTL or TR" -}}
{{- end -}}
{{- if or (eq .Values.global.siteRole "warm_standby") (eq .Values.global.siteRole "restore") -}}
  {{- if ne .Values.global.activationStage "standby" -}}{{ fail "standby/restore activationStage must be standby" }}{{- end -}}
  {{- if .Values.global.externalSideEffectsEnabled -}}{{ fail "standby/restore external side effects must be false" }}{{- end -}}
  {{- if or .Values.providerCredentialsSecretRef.name .Values.providerCredentialsSecretRef.rootCAKey -}}{{ fail "standby/restore must not reference provider credentials" }}{{- end -}}
  {{- if .Values.webhookSigningSecretRef.name -}}{{ fail "standby/restore must not reference webhook signing secrets" }}{{- end -}}
{{- end -}}
{{- $reviewedComponents := (.Files.Get "files/reviewed-components.yaml" | fromYaml) -}}
{{- if ne (len .Values.components) (len $reviewedComponents) -}}
  {{- fail "component inventory immutable contract drift" -}}
{{- end -}}
{{- range $name, $expected := $reviewedComponents -}}
  {{- $actual := index $.Values.components $name -}}
  {{- if not $actual -}}
    {{- fail (printf "component %s immutable contract drift" $name) -}}
  {{- end -}}
  {{- if ne (toJson (omit $actual "replicas" "runtimeSecretRef")) (toJson $expected) -}}
    {{- fail (printf "component %s immutable contract drift" $name) -}}
  {{- end -}}
{{- end -}}
{{- if ne ((index .Values.components "media-gateway").replicas | int) 0 -}}
  {{- fail "media-gateway replicas must remain zero until the production composition root is reviewed" -}}
{{- end -}}
{{- if eq .Values.global.siteRole "warm_standby" -}}
  {{- $warmWebContract := dict
        "enabled" true
        "image" "web"
        "command" (list "/usr/sbin/nginx")
        "args" (list "-g" "daemon off;")
        "mode" ""
        "replicas" 0
        "activationStage" "api"
        "port" 8080
        "publicIngress" true
        "sideEffect" false
        "providerCredentials" false
        "runtimeSecretRef" (dict "name" "")
        "dependencies" (list "otel") -}}
  {{- $warmProviderContract := dict
        "enabled" true
        "image" "provider-gateway"
        "command" (list "/app/service")
        "args" (list)
        "mode" ""
        "replicas" 0
        "activationStage" "provider"
        "port" 8084
        "publicIngress" false
        "sideEffect" true
        "providerCredentials" true
        "runtimeSecretRef" (dict "name" "")
        "dependencies" (list "database" "redis" "redpanda" "otel" "epochAuthority" "allowedGateway") -}}
  {{- if ne (toJson (index .Values.components "web")) (toJson $warmWebContract) -}}{{ fail "warm standby web component contract drift" }}{{- end -}}
  {{- if ne (toJson (index .Values.components "provider-gateway")) (toJson $warmProviderContract) -}}{{ fail "warm standby provider-gateway component contract drift" }}{{- end -}}
  {{- if or (not .Values.global.globalKillSwitch) (not .Values.global.providerKillSwitch) -}}{{ fail "warm standby kill switches must remain enabled" }}{{- end -}}
  {{- if or (ne (.Values.warmStandby.webReplicas | int) 1) (ne (.Values.warmStandby.providerGatewayReplicas | int) 1) -}}{{ fail "warm standby requires exactly one web and one passive provider-gateway replica" }}{{- end -}}
  {{- $_ := required "warm standby web runtime ConfigMap reference is required" .Values.webRuntimeConfigMapRef.name -}}
  {{- $_ = required "warm standby dedicated database Secret reference is required" .Values.standbyDatabaseSecretRef.name -}}
  {{- if ne .Values.standbyDatabaseSecretRef.key "STANDBY_DATABASE_URL" -}}{{ fail "warm standby dedicated database Secret key must be STANDBY_DATABASE_URL" }}{{- end -}}
  {{- if or
        (eq .Values.standbyDatabaseSecretRef.name .Values.network.externalDependencies.database.secretRef.name)
        (eq .Values.standbyDatabaseSecretRef.name .Values.network.externalDependencies.otel.secretRef.name) -}}
    {{- fail "warm standby dedicated database Secret must be distinct from dependency Secrets" -}}
  {{- end -}}
  {{- if eq .Values.network.externalDependencies.database.secretRef.name .Values.network.externalDependencies.otel.secretRef.name -}}{{ fail "warm standby database and OTel Secret references must be distinct" }}{{- end -}}
  {{- if or
        (ne (toJson .Values.network.externalDependencies.database.ports) (toJson (list 5432)))
        (ne .Values.network.externalDependencies.database.secretRef.key "DATABASE_URL") -}}
    {{- fail "warm standby database dependency contract drift" -}}
  {{- end -}}
  {{- if or
        (ne (toJson .Values.network.externalDependencies.otel.ports) (toJson (list 4318)))
        (ne .Values.network.externalDependencies.otel.secretRef.key "OTEL_EXPORTER_OTLP_ENDPOINT") -}}
    {{- fail "warm standby OTel dependency contract drift" -}}
  {{- end -}}
{{- else -}}
  {{- if or (ne (.Values.warmStandby.webReplicas | int) 0) (ne (.Values.warmStandby.providerGatewayReplicas | int) 0) -}}{{ fail "warm standby replicas are forbidden outside the warm standby site" }}{{- end -}}
  {{- if .Values.standbyDatabaseSecretRef.name -}}{{ fail "standby database Secret reference is forbidden outside the warm standby site" }}{{- end -}}
  {{- if ne .Values.standbyDatabaseSecretRef.key "STANDBY_DATABASE_URL" -}}{{ fail "standby database Secret key contract drift" }}{{- end -}}
{{- end -}}
{{- $seenImageRepositories := dict -}}
{{- $seenImageDigests := dict -}}
{{- range $imageName, $image := .Values.images -}}
  {{- if and (eq $imageName "media-gateway") (not $image.repository) (not $image.digest) -}}
    {{- /* Optional v2.0 media-gateway placeholder omitted (replicas locked to 0 in v1.0). */ -}}
  {{- else -}}
  {{- $_ = required (printf "images.%s.repository is required" $imageName) $image.repository -}}
  {{- $_ = required (printf "images.%s.digest is required" $imageName) $image.digest -}}
  {{- if ne (base $image.repository) $imageName -}}
    {{- fail (printf "images.%s.repository must end with its exact logical image name" $imageName) -}}
  {{- end -}}
  {{- if hasKey $seenImageRepositories $image.repository -}}
    {{- fail (printf "images.%s.repository is reused across production images" $imageName) -}}
  {{- end -}}
  {{- $_ = set $seenImageRepositories $image.repository true -}}
  {{- if not (regexMatch "^sha256:[0-9a-f]{64}$" $image.digest) -}}
    {{- fail (printf "images.%s.digest must be a sha256 digest" $imageName) -}}
  {{- end -}}
  {{- if hasKey $seenImageDigests $image.digest -}}
    {{- fail (printf "images.%s.digest is reused across production images" $imageName) -}}
  {{- end -}}
  {{- $_ = set $seenImageDigests $image.digest true -}}
  {{- if regexMatch "(:latest|@latest)$" $image.repository -}}
    {{- fail (printf "images.%s.repository must not contain a floating tag" $imageName) -}}
  {{- end -}}
  {{- end -}}
{{- end -}}
{{- range $name, $dependency := .Values.network.externalDependencies -}}
  {{- $_ = required (printf "dependency %s release is required" $name) $dependency.release -}}
  {{- $_ = required (printf "dependency %s artifactDigest is required" $name) $dependency.artifactDigest -}}
  {{- $_ = required (printf "dependency %s configurationChecksum is required" $name) $dependency.configurationChecksum -}}
  {{- $_ = required (printf "dependency %s readinessEvidenceRef is required" $name) $dependency.readinessEvidenceRef -}}
  {{- if not (regexMatch "^sha256:[0-9a-f]{64}$" $dependency.artifactDigest) -}}
    {{- fail (printf "dependency %s artifactDigest must be sha256" $name) -}}
  {{- end -}}
  {{- if not (regexMatch "^[0-9a-f]{64}$" $dependency.configurationChecksum) -}}
    {{- fail (printf "dependency %s configurationChecksum must be sha256" $name) -}}
  {{- end -}}
  {{- if eq (len $dependency.cidrs) 0 -}}{{ fail (printf "dependency %s requires explicit CIDRs" $name) }}{{- end -}}
  {{- if and
        (eq $.Values.global.siteRole "warm_standby")
        (has $name (list "database" "otel"))
        (gt (len $dependency.cidrs) 4) -}}
    {{- fail (printf "warm standby dependency %s permits at most four narrow CIDRs" $name) -}}
  {{- end -}}
  {{- range $cidr := $dependency.cidrs -}}
    {{- if or (eq $cidr "0.0.0.0/0") (eq $cidr "::/0") -}}{{ fail (printf "dependency %s contains an allow-all CIDR" $name) }}{{- end -}}
    {{- if and (eq $.Values.global.siteRole "warm_standby") (has $name (list "database" "otel")) -}}
      {{- $narrowPrivateIPv4 := and
            (regexMatch "^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.)" $cidr)
            (regexMatch "/(2[89]|3[0-2])$" $cidr) -}}
      {{- $narrowPrivateIPv6 := and
            (regexMatch "^[fF][cCdD]" $cidr)
            (regexMatch "/12[0-8]$" $cidr) -}}
      {{- if not (or $narrowPrivateIPv4 $narrowPrivateIPv6) -}}
        {{- fail (printf "warm standby dependency %s requires a narrow private RFC1918/ULA CIDR (/28+ IPv4 or /120+ IPv6)" $name) -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
  {{- if ne $name "allowedGateway" -}}
    {{- $_ = required (printf "dependency %s secretRef.name is required" $name) $dependency.secretRef.name -}}
    {{- $_ = required (printf "dependency %s secretRef.key is required" $name) $dependency.secretRef.key -}}
  {{- end -}}
{{- end -}}
{{- if and .Values.global.externalSideEffectsEnabled (ne .Values.global.siteRole "primary") -}}
{{- fail "external side effects may be enabled only at the primary site" -}}
{{- end -}}
{{- $runtimeSecretNames := dict -}}
{{- range $name, $component := .Values.components -}}
  {{- if eq $component.image "web" -}}
    {{- if $component.runtimeSecretRef.name -}}{{ fail "web component must not reference a runtime Secret" }}{{- end -}}
  {{- else if eq $.Values.global.siteRole "primary" -}}
    {{- if $component.enabled -}}
      {{- $secretName := required (printf "components.%s.runtimeSecretRef.name is required at the primary site" $name) $component.runtimeSecretRef.name -}}
      {{- if hasKey $runtimeSecretNames $secretName -}}{{ fail (printf "components.%s.runtimeSecretRef.name must be unique per enabled backend workload" $name) }}{{- end -}}
      {{- $_ = set $runtimeSecretNames $secretName true -}}
    {{- end -}}
  {{- else if $component.runtimeSecretRef.name -}}
    {{- fail (printf "standby/restore component %s must not reference runtime secrets" $name) -}}
  {{- end -}}
  {{- if and (ne $.Values.global.siteRole "primary") (ne ($component.replicas | int) 0) -}}
    {{- fail (printf "standby/restore component %s configured replicas must remain zero" $name) -}}
  {{- end -}}
{{- end -}}
{{- $webhook := index .Values.components "pipeline-webhook" -}}
{{- $currentStage := include "sms-platform.stageNumber" .Values.global.activationStage | int -}}
{{- $webhookStage := include "sms-platform.stageNumber" $webhook.activationStage | int -}}
{{- $webhookActive := and (eq .Values.global.siteRole "primary") $webhook.enabled (gt ($webhook.replicas | int) 0) (ge $currentStage $webhookStage) -}}
{{- if $webhookActive -}}
  {{- $_ := required "active pipeline-webhook signing Secret reference is required" .Values.webhookSigningSecretRef.name -}}
{{- end -}}
{{- if .Values.webhookSigningSecretRef.name -}}
  {{- if hasKey $runtimeSecretNames .Values.webhookSigningSecretRef.name -}}{{ fail "webhook signing Secret must be distinct from workload runtime Secrets" }}{{- end -}}
  {{- if eq .Values.webhookSigningSecretRef.name .Values.providerCredentialsSecretRef.name -}}{{ fail "webhook signing Secret must be distinct from provider credentials" }}{{- end -}}
{{- end -}}
{{- if and .Values.global.externalSideEffectsEnabled (ne .Values.providerCredentialsSecretRef.key "PROVIDER_CREDENTIAL_REF") -}}
{{- fail "providerCredentialsSecretRef.key must be PROVIDER_CREDENTIAL_REF" -}}
{{- end -}}
{{- if and .Values.providerCredentialsSecretRef.rootCAKey (ne .Values.providerCredentialsSecretRef.rootCAKey "provider-root-ca.pem") -}}
{{- fail "providerCredentialsSecretRef.rootCAKey must be empty or provider-root-ca.pem" -}}
{{- end -}}
{{- if ne .Values.webRuntimeConfigMapRef.key "runtime-config.json" -}}
{{- fail "webRuntimeConfigMapRef.key must be runtime-config.json" -}}
{{- end -}}
{{- $activationNumber := include "sms-platform.stageNumber" .Values.global.activationStage | int -}}
{{- if and (lt $activationNumber 3) .Values.global.externalSideEffectsEnabled -}}
{{- fail "standby/database/api stages must keep external side effects disabled" -}}
{{- end -}}
{{- if and (ge $activationNumber 3) (not .Values.global.externalSideEffectsEnabled) -}}
{{- fail "provider-canary/provider/async stages require explicit external side effect enablement" -}}
{{- end -}}
