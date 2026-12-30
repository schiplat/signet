# Contributing

Thanks for your interest in contributing to Signet.

## Getting started

Prerequisites: Rust (stable), Node.js ≥ 18 + pnpm, PostgreSQL ≥ 14.

```bash
cp .env.example .env          # configure SIGNET_DATABASE_URL, etc.
docker compose -f build/docker-compose.yml --profile dev up -d db   # optional: local Postgres
cargo run -p signet           # backend on :8443
cd dashboard && pnpm install && pnpm dev   # dashboard on :5173
```

See [docs/local-development.md](./docs/local-development.md) for the full setup.

## Workflow

1. Fork the repository and create a feature branch from `master`.
2. Make focused, self-contained changes.
3. Keep commits small and reviewable; one logical change per commit.
4. Open a pull request with a clear description of the "why".

## Commit messages

Write all commit messages in **English**, imperative mood, present tense:

```text
Add login trend chart to overview

Fix MFA disable flow when policy is enforced
```

Keep the subject under ~72 characters; add a body for the "why" when needed.
Commit messages are English only — subject, body, and PR titles/descriptions.

## Code style

### Rust

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

- Follow `rustfmt` and `clippy` (CI fails on warnings).
- Logging is structured: static messages, key-value fields, errors in an
  `error` field. Never interpolate dynamic values into the log message, and
  never log secrets or personal data.

### SQL in `query!` macros and `.sqlx/`

Newer code checks its SQL at compile time through sqlx's `query!` /
`query_as!` / `query_scalar!` macros (so far: `setup.rs`, `recovery.rs`; use
them for new code and when touching a converted file). Their schema
descriptions live in the checked-in `.sqlx/` directory, which is what lets
every build compile without a database — CI, Docker image builds included.

If you change SQL inside a macro, the build fails until the metadata is
regenerated against a live database:

```bash
DATABASE_URL=postgres://signet:signet@127.0.0.1:5433/signet_test \
  cargo sqlx prepare --workspace
git add .sqlx
```

CI verifies the metadata is in step with the code; a stale `.sqlx/` is a
build failure, not a silent drift.

### Dashboard (Vue 3)

```bash
cd dashboard
pnpm typecheck
pnpm build
```

- TypeScript strict; run `pnpm typecheck` before committing.
- Follow the existing component/style conventions (Tailwind CSS v4).

## Tests

- Backend tests connect via `SIGNET_DATABASE_URL`.
- Add or update tests for bug fixes and new behavior where practical.

## Documentation

- Update the relevant files under `docs/` when behavior changes.
- `docs/` is the English source of truth; `docs/zh-CN/` holds the Chinese
  translations. Keep both in sync.
- `README.md` is the English default; `README.zh-CN.md` is the Chinese
  translation. Keep both in sync.

## License

By contributing, you agree that your contributions will be licensed under the
[MIT License](./LICENSE).
