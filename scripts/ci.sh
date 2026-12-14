#!/usr/bin/env bash
# Run locally what .github/workflows/ci.yml runs, in the same order and with
# the same flags — copied verbatim from the workflow so a local pass cannot
# diverge from CI the way a hand-typed close-enough command can (that gap once
# shipped a red master: bare `vue-tsc --noEmit` is not `pnpm typecheck`, and
# clippy without `--all-features` is not clippy). The docs lint at the end is
# a local-only extra guard on top of CI, not a CI step.
#
# Usage: scripts/ci.sh          (from the repository root)

set -euo pipefail
cd "$(dirname "$0")/.."

step() { printf '\n=== %s\n' "$1"; }

step "Rust fmt"
cargo fmt --all -- --check

step "Rust clippy (all targets, all features)"
cargo clippy --all-targets --all-features -- -D warnings

step "cargo audit"
cargo audit

step "cargo test"
cargo test -p signet

step "Dashboard: install (frozen), typecheck, build, prod audit"
(
  cd dashboard
  pnpm install --frozen-lockfile
  pnpm typecheck
  pnpm test
  pnpm build
  pnpm audit --prod
)

step "Docs lint (English corruption guard)"
python3 -I scripts/lint-docs-en.py

printf '\nAll CI gates green.\n'
