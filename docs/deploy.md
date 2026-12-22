# Build and deploy layout

> English · [简体中文](./zh-CN/deploy.md)

Signet splits "build the image" and "run production" into two directories so the
repository root does not accumulate compose files.

| Directory | Responsibility |
|------|------|
| [`build/`](../build/) | Dockerfile + **local** compose (optional Postgres) |
| [`deploy/`](../deploy/) | **Production** compose (pull-only); `.env` is provided by the deployment environment |

Day-to-day development still runs on `cargo run` + `pnpm dev`; the two compose
stacks below are for containerised integration and rollout.

---

## 1. `build/` — image and local orchestration

| File | Purpose |
|------|------|
| `Dockerfile` | Multi-stage: build the dashboard → compile `signet` → slim runtime image |
| `Dockerfile.runtime` | Used by CI: copies the released per-architecture binaries into a multi-arch image, no compilation |
| `docker-compose.yml` | Local: builds `signet` from `Dockerfile`; `--profile dev` optionally starts Postgres |

Run from the **repository root**:

```bash
# Local Postgres only (host port 5433; database/user/password all "signet")
docker compose -f build/docker-compose.yml --profile dev up -d db

# Build and start the application image (needs a repo-root .env with SIGNET_DATABASE_URL)
docker compose -f build/docker-compose.yml up -d --build
```

The `signet` service builds from the repository root and points `env_file` at
`../.env`. The `signet_data` volume mounts at `/app/data` (JWT and encryption
keys, see below).

The release pipeline (`build-signet-image.yml`) uses `build/Dockerfile.runtime`
to bake the `linux-amd64` and `linux-arm64` binaries from a GitHub Release into
one multi-arch manifest, then pushes it to ACR / Docker Hub. `docker pull`
selects the matching architecture automatically.

---

## 2. `deploy/` — production orchestration

| File | Purpose |
|------|------|
| `docker-compose.yml` | **Pull-only**, no build; joins the external `manager-net` network |
| `docker-compose.env-file.yml` | Optional overlay: also loads `deploy/.env` into the container |

Production does not start a database in this stack: it connects to an existing
Postgres via `SIGNET_DATABASE_URL`, with `postgres` as the host on `manager-net`.

Environment variables are the primary path — the deployment system injects
them, and `SIGNET_DATABASE_URL` is required (no fallback to the built-in
localhost default):

```bash
cd deploy
export SIGNET_IMAGE="<registry>/<namespace>/signet:<tag>"
export SIGNET_DATABASE_URL="postgres://signet:<password>@postgres:5432/signet"
docker compose pull
docker compose up -d
```

A dotenv file is still supported as an optional compatibility layer:

```bash
cd deploy
cp ../.env.example .env   # set SIGNET_IMAGE and SIGNET_DATABASE_URL
docker compose -f docker-compose.yml -f docker-compose.env-file.yml up -d
```

The base file's `environment:` values win over the same keys in `.env`; use the
overlay when you want the wider settings surface (SMTP, metrics, optional
integrations) from the file. Buz or any other pipeline can provide either form
from its own secret store. The image workflow publishes only the image; no
configuration bundle is uploaded anywhere.

First deployment: open the issuer URL; the dashboard redirects to `/setup` to
create the first administrator.

---

## 3. Key directory `/app/data`

The container (and the default local path `./data/`) persists two key files:

| File | Purpose |
|------|------|
| `jwt_private.pem` | RS256: signs and verifies OIDC JWTs |
| `encryption.key` | AES-256-GCM: encrypts sensitive columns at rest (TOTP secrets, webhook secrets) |

- Generated automatically on first start when absent.
- Production mounts the Docker volume `signet_data` at `/app/data`; **losing or
  rotating them invalidates issued tokens and makes stored TOTP secrets
  unreadable**.
- The repository's `./data/` is a local artifact only and is not shipped in the
  image. See [security.md §7](./security.md#7-keys-and-configuration).

> **Instances sharing one database must share one `encryption.key`**: TOTP and
> webhook secrets are AES-GCM ciphertexts under that key. Two instances on the
> same database with different keys write ciphertext the other cannot read
> (symptom: a TOTP enrolled on instance A fails base32 decoding on instance B).
> The production compose satisfies this through the shared `signet_data` volume;
> a split deployment must point every instance's `SIGNET_ENCRYPTION_KEY_PATH` at
> the same content. Startup records the key fingerprint in `app_settings`
> (`crypto.encryption_key_fingerprint`) and refuses to start on a mismatch; if
> you are deliberately re-keying, delete that row to re-arm the check (old
> ciphertexts still need handling). `jwt_private.pem` has no such constraint:
> instances may sign with their own keys (different issuers), and JWKS is served
> per issuer.

---

## 4. Running the directory-sync CLI inside the container

`signet sync …` reuses the same `build_state` as the server, so it is **not** a
lightweight client: on start it connects to the database, runs migrations, loads
(and if necessary **generates**) `jwt_private.pem` and `encryption.key`,
re-encrypts webhook secrets, and prunes audit logs.

```bash
# Execute inside the target container: same cwd, env and key volume as the server
docker compose -f deploy/docker-compose.yml exec signet \
  signet sync sources

docker compose -f deploy/docker-compose.yml exec signet \
  signet sync run --source corp-ldap --dry-run
```

Points to keep in mind:

- **Run it inside the server container** (or at least ensure
  `SIGNET_DATABASE_URL` and `SIGNET_ENCRYPTION_KEY_PATH` point at the same
  values). Running elsewhere with a different key path creates a **new** key
  file in the current directory and then fails to decrypt existing ciphertext;
  even if it happens to work, it leaves a key artifact inconsistent with the
  server.
- The container's cwd is `/app`, env comes from the compose `env_file` (there is
  no `.env` in the image), and the key volume is at `/app/data` — all three match
  the server, so `exec` is enough; do not hand-assemble environment variables.
- Running the binary on the host makes `dotenvy` read `.env` from the **current
  working directory**; always `cd` to the directory holding the env file, or it
  silently falls back to the built-in defaults (e.g. the default database and
  `./data/` key paths).
- Logs go to stdout; a pipeline consumer needs `RUST_LOG=off`:

```bash
docker compose -f deploy/docker-compose.yml exec -T signet \
  env RUST_LOG=off signet sync sources --json | jq -r '.[].code'
```

- Concurrent runs with the scheduler or a manual trigger are serialised by
  the single-run partial unique index; the later caller gets
  `another sync run for this source is already in progress`.
- Full commands, output, exit codes and `--dry-run` semantics: see
  [directory-sync.md §9](./directory-sync.md#9-command-line).

---

## 4.5 Signing-key rotation

`signet keys rotate` generates a new key, writes the **public** half of the old
one into `SIGNET_JWT_RETIRED_KEY_DIR` (default `./data/retired_keys`), and
atomically replaces `SIGNET_JWT_PRIVATE_KEY_PATH`. Running instances poll the key
file fingerprint every 30 seconds and hot-reload the ring, **no restart needed**:

- Newly issued access/id tokens are signed with the new `kid`;
- Tokens signed by the old key still verify until they expire naturally (JWKS
  publishes both public keys; clients follow `kid`);
- The old private key is not kept (only the public half is written), so rotation
  does not widen private-key exposure;
- If the key file briefly disappears, the watcher does **not** generate a
  replacement; it keeps the current ring and waits for the file to return.

```bash
# Inside the container (the volume persists both paths under /app/data)
docker compose -f deploy/docker-compose.yml exec -T signet signet keys rotate
# No restart; effective within ~30s (or restart to load immediately)
curl -s https://<issuer>/.well-known/jwks.json | jq '.keys[].kid'   # both kids
```

It can be repeated: each run retires the current key and generates a new one; the
retired directory names keys by `kid`, so repeated rotations overwrite idempotently.

The retired directory is not cleaned automatically (public keys carry no
disclosure risk). Once old tokens have expired it can be shrunk:

```bash
signet keys prune --keep 3   # keep only the three most recent retired public keys
```

Both commands write an audit row (`keys.rotate` / `keys.prune`, actor `cli`) —
command-line operations are on the trail like everything else.

---

## 4.6 Recovering a lost administrator

`/setup` opens exactly once per instance; when every administrator is gone
(disabled, or the founder account lost), recovery is a new account created on
the host:

```bash
# Inside the container (needs the database and the sign-in allowlist to admit
# the address)
docker compose -f deploy/docker-compose.yml exec -T signet \
  signet admin create --email admin@<domain>
```

The command prints a one-time link that sets the new administrator's first
password (30 minutes, single-use; an unused link re-issues on a repeat call).
The account has no usable password before the link is used. The creation is
audited (`admin.create`, actor `cli`). There is no way to re-run `/setup` on an
initialised instance — see [security.md §2.10](./security.md) for the model.

---

## 4.7 Supported topology: a single active instance

Signet is designed and verified for a **single active instance**. Three pieces of
in-process state — the rate-limit buckets (shareable, see below), the passkey
challenge store, and the runtime-settings snapshot (except challenges already
persisted) — are not shared across replicas by default. Behind a load balancer
this shows up as: the rate-limit budget multiplied by the replica count (until
`SIGNET_RATE_LIMIT_SHARED=1` opts into the shared window), passkey sign-in
failing without sticky sessions, and setting changes taking up to 30 seconds to
reach other replicas. Everything else — sessions, SCIM, audit, sync mutual
exclusion, and the outbox (its worker claims rows with `FOR UPDATE SKIP LOCKED`,
so replicas split the queue rather than double-deliver) — lives in the database
and is replica-safe.

The federated-OIDC discovery cache is also process-local (see below); unlike
the three above, a miss there is only an extra upstream fetch and never changes
a protocol decision.

Runtime settings and the signing-key ring both re-read every 30 seconds, so that
interval bounds cross-replica propagation (`signet keys rotate` also hot-loads
per replica, no restart). Before scaling horizontally, switch the rate limiter
to its shared store (below) and design a shared store for passkey challenges —
do not just attach a load balancer.

The in-process caches are deliberate trade-offs, not oversights:

- **Passkey ceremony state** stays in memory. Upstream `webauthn-rs` puts
  serialisation of that state behind the `danger-allow-state-serialisation`
  feature and explicitly warns against using it; persisting `CeremonyState`
  would require that "danger" switch and violate fail-closed. Multi-replica
  passkey sign-in needs sticky sessions or an upstream-supported state export.
- **Rate-limit buckets** are in memory **by default** (single instance, zero
  extra cost). Multi-replica deployments opt into a shared window with
  `SIGNET_RATE_LIMIT_SHARED=1`: every replica then takes the admission decision
  from one `rate_limit_buckets` row per client IP in Postgres, so N replicas
  enforce one budget instead of N. The trade is one conditional upsert per
  admitted request, and the window **fails open** during a database outage
  (rate limiting blunts abuse; it must not turn a degraded dependency into a
  full outage — every skip is logged). Rows older than a day are swept by
  maintenance. The per-replica memory limiter stays the default: enable the
  shared switch only when replicas actually share one database.
- **The federated OIDC discovery cache** (5-minute TTL) stays in memory. It is
  a latency optimisation, not correctness state: a cache miss only costs that
  replica one extra upstream request and never affects any protocol check.

### Reverse proxy and client IP

`X-Forwarded-For` / `X-Real-IP` are honoured only when the direct peer is in
`SIGNET_TRUSTED_PROXIES`; when the list is empty (the default) forwarding
headers are ignored and the peer address is used. That safe default also means a
**reverse-proxy deployment must configure the list explicitly** — otherwise
every client IP collapses to the proxy address and audit rows, IP allowlists
and per-IP rate limits all see one shared "client".

So the omission is visible in the logs instead of silent:

- At startup, an empty `SIGNET_TRUSTED_PROXIES` logs one `warn` saying the peer
  address is in use and how to configure a proxy deployment;
- At runtime, a request that carries `X-Forwarded-For` / `X-Real-IP` from a
  peer that is not in the list logs **one** `warn` per process (with the peer
  address), never one per request.

`SIGNET_TRUSTED_PROXIES` takes comma-separated IPs or CIDRs (for example
`10.0.0.0/8,172.17.0.5`), is parsed once at process start, and malformed input
fails startup.


## 4.8 Alerting (Alertmanager)

Two complementary halves:

**Pull** — `deploy/prometheus-alerts.yml` ships a rule set for the metrics the
instance exposes on the metrics socket: sync staleness, open conflicts, outbox
backlog and drops, and sync failures. Copy it into your Prometheus rules and
reference it from `rule_files`; the expressions assume a `signet` job label.
The dropped and backlog alerts are the ones that matter for security alerts
specifically — they fire when notifications stop arriving, which no in-app
signal can tell you.

**Push** — for deployments without a scraper, Signet evaluates the same
conditions itself every five minutes (scheduled directory sources without a
successful run in over 24h; open sync conflicts; an outbox backlog beyond 50
rows) and delivers **Alertmanager-webhook-shaped payloads** (version-4 JSON)
through the durable outbox, so a receiver blip or restart loses nothing.
Opt-in per receiver — the Webhooks dialog's **Health alerts** switch
(`health_alerts` on the API); audit-event consumers are untouched unless they
ask. Firing follows the rule set's `for:` semantics: a condition notifies on
the evaluation after its hold elapsed (immediately for sync staleness, 1h for
conflicts, 15m for the backlog), a still-firing condition re-notifies every 12
hours, and a cleared condition sends one `resolved` push. The generic HMAC
signature covers these deliveries like any other; their delivery-history rows
carry no audit event.

---

## 4.9 Protecting internal services (forward-auth)

Signet exposes `GET /api/v1/verify` for reverse proxies that gate arbitrary
internal services (Grafana, Prometheus, Portainer, legacy admin panels) with
Signet's session — the same pattern Authelia popularized (`nginx auth_request`,
Traefik `ForwardAuth`, Caddy `forward_auth`). A valid session answers `200`
with `X-Forwarded-User` / `X-Forwarded-Email` / `X-Forwarded-Groups` /
`X-Forwarded-Name`; no session answers `401` or, when the proxy passes the
original URL as `?rd=`, a `302` into the sign-in page with a **signed**
bounce-back.

Setup:

1. Set the session cookie's domain: Settings → Server identity → **Session
   cookie domain** (default from `SIGNET_SESSION_COOKIE_DOMAIN`) — e.g.
   `corp.example` when Signet lives on `sso.corp.example`. The session cookie
   must reach protected sibling hosts for their lookups to see it. **This
   widens the cookie to every subdomain — only do it when you control them
   all.** Empty (host-only), the endpoint stays up but a sibling host can
   never see a session, so `rd` redirects stay off.
2. Point the proxy at `https://<signet>/api/v1/verify`. nginx sketch:

   ```nginx
   location /protected/ {
       auth_request /_signet_verify;
       auth_request_set $user $upstream_http_x_forwarded_user;
       auth_request_set $groups $upstream_http_x_forwarded_groups;
       proxy_set_header X-Forwarded-User $user;
       proxy_set_header X-Forwarded-Groups $groups;
       proxy_pass http://grafana.internal:3000/;
   }
   location = /_signet_verify {
       internal;
       proxy_pass https://sso.corp.example/api/v1/verify;
       proxy_pass_header X-Forwarded-User;
       proxy_set_header X-Forwarded-For $remote_addr;
   }
   ```

   Traefik (labels):

   ```yaml
   labels:
     - "traefik.http.routers.grafana.middlewares=signet@file"
     - "traefik.http.middlewares.signet.forwardauth.address=https://sso.corp.example/api/v1/verify?rd=%2F"
     - "traefik.http.middlewares.signet.forwardauth.authResponseHeaders=X-Forwarded-User,X-Forwarded-Email,X-Forwarded-Groups,X-Forwarded-Name"
   ```

3. **Header hygiene is mandatory**: the proxy must strip any
   client-supplied `X-Forwarded-User` / `X-Forwarded-Groups` before the
   upstream sees them — Signet's response headers are only copied onto the
   *proxy's* upstream request, so a client that forges the header directly
   would impersonate anyone. nginx's `auth_request` + `auth_request_set`
   pattern does this by construction; Traefik replaces the listed headers.
4. The `rd` bounce is signed (HMAC under the application key, 10-minute
   expiry, host constrained to the cookie domain) and re-validated after
   login, so a hand-edited URL cannot become an open redirect.

---

## 5. How this relates to daily development

| Scenario | Recommended path |
|------|----------|
| Change Rust / dashboard code | `cargo run -p signet` + `pnpm dev` under `dashboard/` |
| Containerised Postgres | the `db` profile in `build/docker-compose.yml` |
| Verify the full image | `--build` on the `signet` service in `build/docker-compose.yml` |
| Run the directory-sync CLI | locally `cargo run -p signet -- sync …`; production see [§4](#4-running-the-directory-sync-cli-inside-the-container) |
| Rollout / self-hosted environments | `deploy/` + an image tag + the rendered `.env` |
