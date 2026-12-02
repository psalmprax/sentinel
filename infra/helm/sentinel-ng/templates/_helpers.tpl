{{- define "sentinel.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "sentinel.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 50 | trimSuffix "-" }}
{{- else if contains (include "sentinel.name" .) .Release.Name }}
{{- .Release.Name | trunc 50 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name (include "sentinel.name" .) | trunc 50 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{/* Common labels; components add app.kubernetes.io/component. */}}
{{- define "sentinel.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
app.kubernetes.io/name: {{ include "sentinel.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/* Selector labels of one component: (dict "root" $ "component" "backend") */}}
{{- define "sentinel.selector" -}}
app.kubernetes.io/name: {{ include "sentinel.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{/* Image of one component: (dict "root" $ "name" "backend") */}}
{{- define "sentinel.image" -}}
{{- printf "%s/%s:%s" .root.Values.image.registry .name (.root.Values.image.tag | default .root.Chart.AppVersion | toString) }}
{{- end }}

{{- define "sentinel.secretName" -}}
{{- default (printf "%s-secrets" (include "sentinel.fullname" .)) .Values.secrets.existingSecret }}
{{- end }}

{{- define "sentinel.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "sentinel.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Secret settings as environment: (dict "root" $ "items" (list (list "ENV_NAME" "secret-key") ...) ["noExtra" true]).
secrets.mode "env": NAME from a secretKeyRef. "files": NAME_FILE pointing at the mounted file, which the core and
the edge read at start-up (app/secret_files.py, secretfiles.go) - for Vault Agent or the Secrets Store CSI driver.
*/}}
{{- define "sentinel.secretEnv" -}}
{{- $root := .root }}
{{- range .items }}
{{- if eq $root.Values.secrets.mode "files" }}
- name: {{ index . 0 }}_FILE
  value: {{ printf "%s/%s" $root.Values.secrets.mountPath (index . 1) | quote }}
{{- else }}
- name: {{ index . 0 }}
  valueFrom:
    secretKeyRef:
      name: {{ include "sentinel.secretName" $root }}
      key: {{ index . 1 }}
{{- end }}
{{- end }}
{{- if not .noExtra }}
{{- range $env, $key := $root.Values.secrets.extraKeys }}
{{- if eq $root.Values.secrets.mode "files" }}
- name: {{ $env }}_FILE
  value: {{ printf "%s/%s" $root.Values.secrets.mountPath $key | quote }}
{{- else }}
- name: {{ $env }}
  valueFrom:
    secretKeyRef:
      name: {{ include "sentinel.secretName" $root }}
      key: {{ $key }}
{{- end }}
{{- end }}
{{- end }}
{{- end }}

{{/* The core's secrets (API and worker) */}}
{{- define "sentinel.coreSecretEnv" -}}
{{- include "sentinel.secretEnv" (dict "root" . "items" (list (list "DATABASE_URL" "database-url") (list "REDIS_URL" "redis-url") (list "SENTINEL_API_KEY" "sentinel-api-key") (list "ONBOARDING_HASH_KEY" "onboarding-hash-key") (list "ENTITY_LINK_PEPPER" "entity-link-pepper") (list "MODEL_SIGNING_KEY" "model-signing-key"))) }}
{{- end }}

{{/* A NATS client's user and password: (dict "root" $ "who" "core"|"worker"|"edge") */}}
{{- define "sentinel.natsEnv" -}}
- name: NATS_USER
  value: {{ index .root.Values.nats.users .who | quote }}
{{ include "sentinel.secretEnv" (dict "root" .root "items" (list (list "NATS_PASSWORD" (printf "nats-%s-password" .who))) "noExtra" true) }}
{{- end }}

{{- define "sentinel.secretMount" -}}
{{- if eq .Values.secrets.mode "files" }}
- name: secrets
  mountPath: {{ .Values.secrets.mountPath }}
  readOnly: true
{{- end }}
{{- end }}

{{- define "sentinel.secretVolume" -}}
{{- if eq .Values.secrets.mode "files" }}
- name: secrets
{{- if .Values.secrets.filesVolume }}
  {{- toYaml .Values.secrets.filesVolume | nindent 2 }}
{{- else }}
  secret:
    secretName: {{ include "sentinel.secretName" . }}
{{- end }}
{{- end }}
{{- end }}

{{/* Private CAs for NATS, Redis and the database, at /etc/sentinel/tls (empty secret name: not mounted). */}}
{{- define "sentinel.caVolume" -}}
- name: cluster-ca
{{- if not (or .Values.tls.natsCaSecret .Values.tls.redisCaSecret .Values.tls.databaseCaSecret) }}
  emptyDir: {}
{{- else }}
  projected:
    sources:
    {{- with .Values.tls.natsCaSecret }}
    - secret:
        name: {{ . }}
        items:
        - key: ca.crt
          path: nats-ca.crt
    {{- end }}
    {{- with .Values.tls.redisCaSecret }}
    - secret:
        name: {{ . }}
        items:
        - key: ca.crt
          path: redis-ca.crt
    {{- end }}
    {{- with .Values.tls.databaseCaSecret }}
    - secret:
        name: {{ . }}
        items:
        - key: ca.crt
          path: database-ca.crt
    {{- end }}
{{- end }}
{{- end }}

{{- define "sentinel.natsUrl" -}}
{{- if .Values.natsUrl }}
{{- .Values.natsUrl }}
{{- else if .Values.nats.enabled }}
{{- printf "tls://%s-nats:4222" (include "sentinel.fullname" .) }}
{{- else }}
{{- fail "set natsUrl (tls://...) or nats.enabled=true" }}
{{- end }}
{{- end }}

{{/* Pod settings without a service account: the migrations hook runs before the release's account exists. */}}
{{- define "sentinel.podCommon" -}}
securityContext:
  {{- toYaml .Values.podSecurityContext | nindent 2 }}
automountServiceAccountToken: false
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end }}

{{- define "sentinel.podSecurity" -}}
{{ include "sentinel.podCommon" . }}
serviceAccountName: {{ include "sentinel.serviceAccountName" . }}
{{- end }}

{{/*
Pod labels: the component's selector labels plus the "app" label the plain manifests' network policies select
on (infra/k8s/pgbouncer.yaml, networkpolicy.yaml), so the chart works with those PostgreSQL, PgBouncer and
NATS manifests: (dict "root" $ "component" "backend" "app" "sentinel-backend")
*/}}
{{- define "sentinel.podLabels" -}}
{{ include "sentinel.selector" . }}
app: {{ .app }}
{{- end }}

{{/* One-host spreading for a component: (dict "root" $ "component" "backend") */}}
{{- define "sentinel.spread" -}}
topologySpreadConstraints:
- maxSkew: 1
  topologyKey: kubernetes.io/hostname
  whenUnsatisfiable: ScheduleAnyway
  labelSelector:
    matchLabels:
      {{- include "sentinel.selector" . | nindent 6 }}
{{- end }}

{{/* NATS users and what each may use. Keep the authorization block identical to infra/k8s/nats.yaml's
(and infra/nats/nats.conf, the DR standby's); tests compare them. */}}
{{- define "sentinel.natsConf" -}}
# BEGIN sentinel authorization
authorization {
  CORE = {
    publish = ["sentinel.>", "federation.>", "$JS.API.>", "$JS.ACK.>", "$JS.FC.>", "_INBOX.>"]
    subscribe = ["sentinel.>", "federation.>", "_INBOX.>"]
  }
  WORKER = {
    publish = ["sentinel.>", "$JS.API.>", "$JS.ACK.>", "$JS.FC.>", "_INBOX.>"]
    subscribe = ["sentinel.>", "_INBOX.>"]
  }
  EDGE = {
    publish = ["sentinel.risk.alert"]
    subscribe = {deny = [">"]}
  }
  users = [
    {user = {{ .Values.nats.users.core | quote }}, password = $NATS_CORE_PASSWORD, permissions = $CORE}
    {user = {{ .Values.nats.users.worker | quote }}, password = $NATS_WORKER_PASSWORD, permissions = $WORKER}
    {{- if .Values.edge.enabled }}
    {user = {{ .Values.nats.users.edge | quote }}, password = $NATS_EDGE_PASSWORD, permissions = $EDGE}
    {{- end }}
  ]
}
# END sentinel authorization
{{- end }}
