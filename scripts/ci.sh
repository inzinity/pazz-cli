#!/bin/bash
# Local CI: the checks GitHub runs, on this machine, at no cost.
#
#   scripts/ci.sh            this OS natively, then Linux in a container
#   scripts/ci.sh native     this OS only (fast)
#   scripts/ci.sh linux      Linux container only
#
# Needs: cargo, cargo-deny, age (and expect) for the interop tests; podman or docker for Linux.
# Not covered: the Windows build, which only GitHub CI runs.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
WHAT=${1:-all}
IMAGE=docker.io/library/rust:1-bookworm

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

native() {
  step "$(uname -s): format"
  cargo fmt --check
  step "$(uname -s): lint"
  cargo clippy --workspace --all-targets --locked -- -D warnings
  step "$(uname -s): dependencies (advisories, licences, sources)"
  command -v cargo-deny >/dev/null || { echo "install cargo-deny (brew install cargo-deny)"; exit 1; }
  cargo deny check
  step "$(uname -s): tests"
  command -v age >/dev/null || echo "note: age not installed; interop tests will skip (brew install age; 1.3 or later)"
  cargo test --workspace --locked --features fast-kdf
  # the fast work factor is for tests only: a normal build must still use the full one
  cargo test --locked --bin pazz release_builds_use_the_full_work_factor
}

linux() {
  local engine
  engine=$(command -v podman || command -v docker || true)
  [ -n "$engine" ] || { echo "Linux leg needs podman or docker"; exit 1; }
  step "Linux ($IMAGE in $(basename "$engine")): format, lint, tests"
  # source is mounted read-only and copied in; registry and build output live in a cached volume
  "$engine" run --rm -v "$ROOT":/src:ro -v pazz-ci-cache:/cache "$IMAGE" bash -euo pipefail -c '
    apt-get -qq update >/dev/null && apt-get -qq install -y expect python3 curl >/dev/null
    /src/scripts/install-age.sh
    rustup component add rustfmt clippy >/dev/null 2>&1
    useradd -m -u 1000 ci 2>/dev/null || true
    mkdir -p /cache && chown 1000:1000 /cache
    mkdir /home/ci/src && tar -C /src --exclude=./target -cf - . | tar -C /home/ci/src -xf -
    chown -R ci: /home/ci/src
    # tests must run as an ordinary user: root bypasses the permission checks under test.
    # no debug info: linking the test binaries with it needs more memory than a small VM has
    runuser -u ci -- env HOME=/home/ci CARGO_HOME=/cache/cargo CARGO_TARGET_DIR=/cache/target \
      CARGO_BUILD_JOBS=2 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 \
      PATH=/usr/local/cargo/bin:/usr/bin:/bin bash -euo pipefail -c "
        cd ~/src
        cargo fmt --check
        cargo clippy --workspace --all-targets --locked -- -D warnings
        cargo test --workspace --locked --features fast-kdf
        cargo test --locked --bin pazz release_builds_use_the_full_work_factor
      "
  '
}

case $WHAT in
  native) native ;;
  linux) linux ;;
  all) native; linux ;;
  *) echo "usage: scripts/ci.sh [native|linux|all]"; exit 2 ;;
esac
step "local CI passed"
