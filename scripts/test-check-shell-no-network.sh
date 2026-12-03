#!/usr/bin/env bash
# Self-test for check-shell-no-network.sh: a clean tree passes, and a tree
# with a network crate (or tokio with `net`) fails.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
script="$root/scripts/check-shell-no-network.sh"
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT

printf 'serde v1.0.0|derive\ntauri v2.0.0|\ntokio v1.0.0|macros,rt\n' >"$dir/clean.txt"
printf 'serde v1.0.0|derive\nreqwest v0.12.0|\n' >"$dir/reqwest.txt"
printf 'tokio v1.0.0|net,rt\n' >"$dir/tokio-net.txt"
printf 'hyper-util v0.1.0|\n' >"$dir/hyper.txt"

"$script" --tree-file "$dir/clean.txt" >/dev/null
for bad in reqwest.txt tokio-net.txt hyper.txt; do
  if "$script" --tree-file "$dir/$bad" >/dev/null 2>&1; then
    echo "::error::self-test: $bad should fail the check" >&2
    exit 1
  fi
done
echo "self-test: clean passes, network crates and tokio net fail"
