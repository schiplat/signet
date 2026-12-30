# E2E — real-host end-to-end verification

Drives two live Signet instances and the quickstart client through the whole
protocol with curl: the OIDC chain a real client performs (discovery, PKCE,
state/nonce, exchange, JWKS-verified id_token, local session), the test-drive
endpoint, the MFA enrollment/TOTP gates, and third-party sign-in with a second
Signet instance as the upstream IdP.

## Topology

```
quickstart (127.0.0.1:3000) ── OIDC ──▶ DOWN (:8443, DB signet_verify)
DOWN ── federation (OIDC + PKCE) ──▶ UP (:8444, DB signet_verify_up)
```

Two databases on purpose: the upstream user population is invisible to the
downstream, so first-time federation exercises the real JIT path and
`jit_mode=off` really refuses an identity with no local account. Each instance
has its own JWT and encryption keys (legitimate — separate databases).

## What the suites pin

- `e2e_core.sh` — setup, client registration, the quickstart round trip
  (including id_token validation failures = script failure), test-drive
  endpoint (one-time code, uncovered-parts note), global-MFA enrollment and
  TOTP gates on the password path.
- `e2e_ops.sh` — a throwaway instance on :8445 exercising the operational
  surface: security/cache headers, /metrics on its own listener (and NOT on
  the public port), RP-initiated logout (GET needs a signed hint, POST does
  not), and `signet keys rotate` / `keys prune` against a real process with
  a JWKS check after restart. Creates and removes its own database/data dir.
- `e2e_sso.sh` — upstream world bootstrap, JIT creation (`sso_jit`, member, no
  password) landing on the `sso_step=enroll` gate with `via=sso`, enrollment
  continuation, auto-link without duplicate accounts, `jit_mode=off` refusal
  (`no_matching_account`, nothing created), and linked identities under jit-off.

## Running

Needs: a host with the repo built (`cargo build -p signet -p axum-oidc-client`
plus `dashboard/dist`), a reachable Postgres for scratch databases, and `psql`.
Both scratch databases are **dropped and recreated** on every run.

The whole suite runs in CI (the `e2e` job in `.github/workflows/ci.yml`, which
provisions its own Postgres 16 service) — so a protocol regression cannot
reach master even when no one ran the suite locally. The lab host remains the
place for the quickstart-client leg, which needs
`cargo build -p axum-oidc-client`.

```bash
# on the lab host, from the repo checkout
bash e2e/run_all.sh            # prints PASS/FAIL per assertion + SUMMARY
                               # (core, sso, ops; exit code = failures)
```

Everything is env-overridable — see `e2e/lib.sh` (`E2E_REPO`, `E2E_DOWN`,
`E2E_UP`, `E2E_PG_*`, `E2E_DB*`). Defaults target loopback (instances and
Postgres on `127.0.0.1`) and carry no host names, addresses or credentials:
set `E2E_PG_HOST` / `E2E_PG_USER` / `E2E_PG_PASS` and the issuer URLs for your
own environment. **Do not point the database names at anything you care about.**
