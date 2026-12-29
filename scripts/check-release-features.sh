#!/usr/bin/env bash
# Fails if the `testing` feature (in-memory fakes) is enabled on any crate
# reachable through normal (non-dev, non-build) edges from what ships:
# rain-cli, rain-app and the desktop shell (which has its own lockfile).
#
# `cargo tree -e normal` is used instead of `cargo metadata`: metadata reports
# features unified with dev-dependencies, so a crate legitimately enabling
# `testing` in its tests would be flagged. `--prefix none` with a fixed
# `{p}|{f}` format gives one parseable line per package, no tree glyphs.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
status=0

check() {
  local label="$1" tree offenders
  shift
  # Not in a pipe: a failing cargo tree must fail the check.
  tree="$(cargo tree --locked -e normal --prefix none --format '{p}|{f}' "$@")"
  offenders="$(
    awk -F'|' '{ n = split($2, f, ","); for (i = 1; i <= n; i++) if (f[i] == "testing") print $1 }' <<<"$tree" |
      sort -u
  )"
  if [ -n "$offenders" ]; then
    echo "::error::feature 'testing' is enabled in $label's normal dependency graph:"
    echo "$offenders"
    status=1
  else
    echo "no test features in $label's normal dependency graph"
  fi
}

check rain-cli --manifest-path "$root/Cargo.toml" -p rain-cli
check rain-app --manifest-path "$root/Cargo.toml" -p rain-app
for target in aarch64-apple-darwin x86_64-apple-darwin; do
  check "rain-desktop ($target)" \
    --manifest-path "$root/apps/desktop/src-tauri/Cargo.toml" --target "$target"
done
exit "$status"
