*Context: this is part of [Guides — Deploy](README.md). Start with the primer if you haven't.*

# Helm — the recommended Kubernetes path

The Helm chart at [`charts/authplane/`](../../../charts/authplane/) is the production-shaped Kubernetes deployment. It wires Postgres, secret management, init-container DB wait, Vault Transit, ingress (separate paths for public + admin), HPA, PDB, NetworkPolicy, and ServiceMonitor.

## What you'll achieve in 15 minutes

- An authserver Deployment with replicas + ServiceMonitor scrape.
- Separate Ingress for the public OAuth surface and the admin surface (IP-allowlist friendly).
- Secrets sourced from a pre-created Kubernetes `Secret` (GitOps-friendly).

## Prereqs

- Kubernetes 1.26+.
- Helm 3.8+.
- A reachable Postgres (managed service, in-cluster, or the chart's Bitnami subchart for dev).
- TLS termination (cert-manager + ingress-nginx is the assumed default).
- Read [Configuration](configuration.md) for the values you're about to set.
- Decide where rate limiting lives. The server's `rate_limit` keys on the TCP peer address and ignores `X-Forwarded-For`; behind ingress-nginx that address is the controller's, so all clients share one bucket. Limit at the Ingress (`nginx.ingress.kubernetes.io/limit-rps`) and set `rate_limit.enabled: false`, or keep the server limit knowing it is per controller replica. See [Kubernetes → cross-cutting concerns](kubernetes.md#cross-cutting-concerns-all-paths).

## Steps

### 1. Install the chart

From source (recommended while iterating):

```bash
git clone https://github.com/AuthPlane/authserver.git
cd authserver
helm dependency update charts/authplane
```

From OCI:

```bash
helm install authplane oci://ghcr.io/authplane/charts/authplane \
  --version 0.4.5 -f values-production.yaml
```

### 2. Pre-create the secrets (production)

Auto-generated `secrets.*` values **rotate on every `helm upgrade`** — never use them outside dev. Mint once and reference:

The secrets must live in the namespace you install into (`authplane` below):

```bash
kubectl create namespace authplane

kubectl -n authplane create secret generic authplane-secrets \
  --from-literal=session-secret=$(openssl rand -hex 32) \
  --from-literal=admin-api-key=$(openssl rand -hex 32)

kubectl -n authplane create secret generic authplane-aes \
  --from-literal=aes-master-key=$(openssl rand -hex 32)
```

Back up the AES key separately: without it the signing keys stored in Postgres cannot be decrypted.

Both keys are validated at boot — `admin-api-key` < 16 chars or in the default blocklist (`changeme`, `dev-admin-key`, …) is rejected. See [Configuration → Secrets](configuration.md#secrets-you-must-mint).

### 3. Production values

```yaml
# values-production.yaml
replicaCount: 3

image:
  repository: authplane/authserver
  tag: ""        # default to .Chart.AppVersion; pin for repeatability

config:
  server:
    issuer: https://auth.example.com    # AUTHPLANE_SERVER_ISSUER
    shutdown_wait: 20s
    allowed_origins:                     # required for browser-based MCP clients
      - https://app.example.com
  storage:
    driver: postgres                     # AUTHPLANE_STORAGE_DRIVER
    postgres:
      max_conns: 25
  signing:
    algorithm: ES256
    key_store: postgres_key              # multi-replica safe; needs data_encryption
  data_encryption:
    driver: aes_master
    aes_master:
      key_env: AUTHPLANE_DATA_ENC_KEY          # name of the env var the chart injects from key aes-master-key
  session:
    secure: true
    same_site: lax
  admin:
    address: ":9001"
  client_credentials:
    enabled: true                        # most MCP integrations need this
  observability:
    logging:  { level: info, format: json }
    metrics:  { provider: prometheus }

externalDatabase:
  host: postgres.prod.svc
  port: 5432
  database: authplane
  sslmode: require
  existingSecret: authplane-db
  existingSecretKey: dsn                  # full DSN in one secret key

secrets:
  existingSecret: authplane-secrets       # contains session-secret + admin-api-key
  dataEncryption:
    existingSecret: authplane-aes         # key: aes-master-key

resources:
  requests: { cpu: 100m, memory: 128Mi }
  limits:   { cpu: 1,    memory: 512Mi }

autoscaling:
  enabled: true
  minReplicas: 3
  maxReplicas: 8
  targetCPUUtilizationPercentage: 70

podDisruptionBudget:
  enabled: true
  minAvailable: 2

networkPolicy:
  enabled: true

serviceMonitor:
  enabled: true
  interval: 15s

ingress:
  enabled: true
  className: nginx
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt-prod
  hosts:
    - host: auth.example.com
      paths: [{ path: /, pathType: Prefix }]
  tls:
    - secretName: auth-tls
      hosts: [auth.example.com]

adminIngress:
  enabled: true
  className: nginx
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt-prod
    nginx.ingress.kubernetes.io/whitelist-source-range: 10.0.0.0/8
  hosts:
    - host: auth-admin.internal.example.com
      paths: [{ path: /, pathType: Prefix }]
  tls:
    - secretName: auth-admin-tls
      hosts: [auth-admin.internal.example.com]
```

Pre-create the Postgres-DSN secret:

```bash
kubectl -n authplane create secret generic authplane-db \
  --from-literal=dsn="postgres://authplane:$PASS@postgres.prod.svc:5432/authplane?sslmode=require"
```

### 4. Install

```bash
helm install authplane oci://ghcr.io/authplane/charts/authplane --version 0.4.5 \
  -f values-production.yaml -n authplane
# or, from a clone: helm install authplane charts/authplane -f values-production.yaml -n authplane
kubectl -n authplane rollout status deploy/authplane --timeout=120s
```

Migrations run automatically inside the main container (`authserver serve` calls `Migrate(ctx)` before binding); the chart's init container only waits for Postgres to be reachable.

## Verify

```bash
# Public surface via Ingress
curl -fsS https://auth.example.com/.well-known/oauth-authorization-server | jq -r .issuer
curl -fsS https://auth.example.com/health | jq .

# Admin surface (allowlisted source)
ADMIN_KEY=$(kubectl -n authplane get secret authplane-secrets -o jsonpath='{.data.admin-api-key}' | base64 -d)
curl -fsS -H "Authorization: Bearer $ADMIN_KEY" \
  https://auth-admin.internal.example.com/admin/stats | jq .

# Prometheus is scraping
kubectl -n authplane get servicemonitor authplane -o yaml | grep -A2 endpoints

# PDB honoured
kubectl -n authplane get pdb authplane
```

## Vault Transit signing

Set [`vault.signing.enabled: true`](../../../charts/authplane/values.yaml) and the chart flips [`AUTHPLANE_SIGNING_KEY_STORE`](../../reference/env-vars.md) to `vault_transit` and injects the connection env vars:

```yaml
vault:
  signing:
    enabled: true
    address: https://vault.vault.svc:8200
    mount: transit
    keyName: authserver-signing
    auth:
      method: approle
    existingSecret: vault-signing-creds     # keys: vault-approle-role-id, vault-approle-secret-id
```

Vault is not vendored — bring your own. For setup, see [HashiCorp Vault Transit](hashicorp-vault-transit.md).

### Vault Transit data encryption

`vault.dataEncryption` encrypts data at rest (the `vault_transit_encrypt` driver) instead of `aes_master`. Put the credential in a Secret in the release namespace and name it:

```yaml
vault:
  dataEncryption:
    enabled: true
    address: https://vault.vault.svc:8200
    mountPath: transit
    keyName: authserver-encrypt
    auth:
      method: approle                       # or token
    existingSecret: vault-encrypt-creds     # keys: vault-token, or vault-approle-role-id + vault-approle-secret-id
```

The chart reads the credential from that Secret into the variables named by `auth.tokenEnv` (default `VAULT_TOKEN`) or `auth.approle.roleIdEnv` / `auth.approle.secretIdEnv`, and tells the server their names. AppRole for data encryption needs chart 0.4.5 / authserver 0.2.5 or later. With neither `existingSecret` nor an inline dev credential (`auth.token`, `auth.approle.roleId` / `secretId`), the chart sets no credential and you supply it through `extraEnv`.

## OIDC federation (Google / Okta / Dex)

```yaml
config:
  oidc:
    enabled: true
    issuer: https://accounts.google.com
    client_id: "YOUR_CLIENT_ID"
    redirect_uri: https://auth.example.com/oidc/callback
    client_secret_ref: CONNECTOR_OIDC_CLIENT_SECRET   # name of the env var injected via extraEnv

extraEnv:
  - name: CONNECTOR_OIDC_CLIENT_SECRET
    valueFrom: { secretKeyRef: { name: oidc-creds, key: client-secret } }
```

Required-when rules: `oidc.issuer`, `oidc.client_id`, `oidc.client_secret`, and `oidc.redirect_uri` must all be HTTPS in production. Verified against [`docs/reference/configuration.md#config-oidc`](../../reference/configuration.md#config-oidc).

## Other values worth knowing

| Value | What it does |
| --- | --- |
| `secrets.connectStateSecret` | Secret for the Broker's connect flow state; needed for any Broker resource (or the `connect-state-secret` key in `secrets.existingSecret`). |
| `existingConfigSecret` | Use your own Secret holding the whole `config.yaml`; the chart then renders no config and checks less (see Runbook). |
| `networkPolicy.egress` | Egress rules when `networkPolicy.enabled`: allow Postgres, your IdP, Vault and DNS. |
| `serviceAccount.projectedToken` | Mount a projected service-account token (for example for cloud workload identity). |
| `serviceMonitor.labels` | Labels your Prometheus Operator selects on (often `release: <prometheus release>`). `serviceMonitor.path` must equal `config.observability.metrics.path`. |
| `terminationGracePeriodSeconds` | Drain time on shutdown; see below. |
| `waitImage` | Image for the wait-for-postgres init container and `helm test`; point it at a mirror in air-gapped clusters. |
| `extraEnv`, `extraObjects` | Extra environment variables for the server, and extra manifests rendered with the release. |
| `config.resources`, `config.broker_providers`, `config.connect` | Resource servers, Broker providers and the connect flow; see [Configuration](../../reference/configuration.md). |

The admin port has its own Service, `authplane-admin`, which is always `ClusterIP`. `service.type` applies to the public Service only.

## Scaling and shutdown

- **Stateless on Postgres** — scale horizontally with HPA, once signing keys are shared: `config.signing.key_store: postgres_key` or Vault Transit. The default keyfile store is single-instance: the chart refuses to render it in an emptyDir with `replicaCount > 1` or `autoscaling.enabled`, and warns when it is on a persistent volume with more than one replica. `persistence.enabled` only keeps a single instance's key across restarts. Tune `config.storage.postgres.max_conns × replicas` against your Postgres connection limit (RDS / Cloud SQL caps are easy to hit).
- **Sessions are signed cookies** — no affinity needed.
- **`terminationGracePeriodSeconds`** — empty by default, so the cluster default (30 s) applies. If you raise `config.server.shutdown_wait` above that, set `terminationGracePeriodSeconds` to `shutdown_wait` plus your load balancer's drain time; otherwise kubelet SIGKILLs the pod mid-drain. See [systemd → SIGTERM](systemd.md#graceful-shutdown).

## Runbook

- **Upgrade**: `helm upgrade authplane charts/authplane -f values-production.yaml --atomic --timeout 5m`. Migrations apply on pod boot. `--atomic` rolls back on failure. Since chart 0.4.3, rendering fails — for `helm upgrade` too, before anything changes — when the chart can see that the server uses the keyfile store with its key in the pod's `/data` volume, `persistence.enabled` is `false`, and `replicaCount > 1` or `autoscaling.enabled`: every pod would have its own key. "Can see" means: `vault.signing.enabled` is false, no `existingConfigSecret` is set, `config.signing.key_store` (or a literal `AUTHPLANE_SIGNING_KEY_STORE` in `extraEnv`) is `keyfile` or unset, and `config.signing.key_path` (or a literal `AUTHPLANE_SIGNING_KEY_PATH` in `extraEnv`) is relative, `/data` or under `/data/`. With an `existingConfigSecret`, a `valueFrom` entry for either variable, or a key path outside `/data`, the chart does not check, and does not stop you. To upgrade such a release, switch to a shared key store (`config.signing.key_store: postgres_key`, or Vault Transit with `vault.signing.enabled: true`), or run one replica (`replicaCount: 1`, `autoscaling.enabled: false`) with `persistence.enabled: true` so its key survives restarts. Switching key stores starts with a new key, so tokens issued before the switch stop verifying.
- **Rotate signing key**: `kubectl -n authplane exec deploy/authplane -- /authserver admin key rotate --config /etc/authplane/config.yaml` (verified against [`cli.md#cli-admin-key-rotate`](../../reference/cli.md#cli-admin-key-rotate)). The image ships the binary at `/authserver`, and the chart starts it with `--config /etc/authplane/config.yaml`; the CLI needs the same flag to reach the server's key store, and without it (or a key-store environment variable) refuses to run. The first line of output names the key store it rotated. The admin API (`POST /admin/keys/rotate`) does the same and also writes a `key.rotated` audit row. Each pod publishes the new key before it signs a token with it, and within 60 seconds in any case; with `signing.key_store: postgres_key`, NOTIFY tells every replica as soon as the rotation commits. No restart is needed — and with the keyfile store and no persistence a restart would replace the key.
- **Purge schedule**: deploy the CronJob from [Backup & purge → Kubernetes CronJob](backup-and-purge.md#kubernetes-cronjob).
- **Uninstall**: `helm uninstall authplane -n authplane`. PVCs are not deleted automatically — `kubectl delete pvc -l app.kubernetes.io/instance=authplane` if you want a clean slate.

## What can go wrong

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| Pods stuck `Init:0/1` | Init container can't reach Postgres | Check `externalDatabase.host`, NetworkPolicy egress, DSN secret. `kubectl describe pod` shows DNS / TCP errors. |
| `helm upgrade` rotates secrets unexpectedly | Inline `secrets.sessionSecret` / `secrets.adminApiKey` regenerate each upgrade | Switch to `secrets.existingSecret: authplane-secrets`. |
| New replicas miss key rotations | `keyfile` store, which is single-instance | Switch `config.signing.key_store` to `postgres_key` (or `vault_transit`). |
| Browser MCP clients fail OAuth | `config.server.allowed_origins` empty (startup `WARN` emitted) | Add your app origins; see [Configuration → cross-cutting](configuration.md). |
| `terminationGracePeriodSeconds` clips drains | Cluster default (30 s) < `shutdown_wait` | Set the chart value `terminationGracePeriodSeconds: <shutdown_wait>+10`. |
| Admin UI accessible from the public internet | `adminIngress` shares hostname with public ingress | Use a distinct hostname + IP allowlist annotation; or set `adminIngress.enabled: false` and `kubectl port-forward`. |

## See also

- [Kubernetes overview](kubernetes.md) — Helm vs raw vs kind decision tree.
- [Raw manifests](kubernetes-raw.md) — same shape without Helm.
- [kind local testing](kind-local-testing.md) — reproduce the chart on a laptop.
- [`charts/authplane/values.yaml`](../../../charts/authplane/values.yaml) — every configurable value.
- [`docs/reference/configuration.md`](../../reference/configuration.md), [`docs/reference/env-vars.md`](../../reference/env-vars.md), [`docs/reference/cli.md`](../../reference/cli.md).
