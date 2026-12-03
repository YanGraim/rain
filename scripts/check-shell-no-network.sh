#!/usr/bin/env bash
# NFR-006 for the desktop shell (apps/desktop/src-tauri): fails if a network
# crate is in its normal dependency graph on macOS, or tokio is built with
# `net`. Same list as scripts/check-no-network.sh (rain-cli).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
manifest="$root/apps/desktop/src-tauri/Cargo.toml"

exact='h2|ureq|isahc|surf|attohttpc|minreq|ehttp|awc|axum|warp|tonic|native-tls|socket2|mio|quinn|trust-dns-resolver|hickory-resolver|async-std|async-net|async-io|smol|tokio-rustls|reqwless|ssh2|libssh2-sys|zmq|nng|websocket|tungstenite|tokio-tungstenite'
prefix='reqwest|hyper|rustls|curl|openssl|actix|libp2p'
banned="^((${exact})|(${prefix})[A-Za-z0-9_-]*)\$"

# Usage: check-shell-no-network.sh [--tree-file FILE]
# --tree-file reads canned `cargo tree --prefix none --format '{p}|{f}'`
# output for one target instead of running cargo; used by its self-test.
check_tree() {
  local tree="$1" label="$2" offenders
  offenders="$(
    awk -F'|' '{ split($1, p, " "); print p[1] }' <<<"$tree" | grep -E "$banned" | sort -u || true
  )"
  if awk -F'|' '$1 ~ /^tokio / { n = split($2, f, ","); for (i = 1; i <= n; i++) if (f[i] == "net") found = 1 } END { exit !found }' <<<"$tree"; then
    offenders="$(printf '%s\ntokio (feature net)' "$offenders" | sed '/^$/d')"
  fi
  if [ -n "$offenders" ]; then
    echo "::error::network crates in the desktop shell graph ($label):"
    echo "$offenders"
    return 1
  fi
  echo "no network crates in the desktop shell graph ($label)"
}

if [ "${1:-}" = "--tree-file" ]; then
  if [ -z "${2:-}" ] || [ ! -r "$2" ]; then
    echo "::error::--tree-file needs a readable file"
    exit 1
  fi
  check_tree "$(cat "$2")" "tree file"
  exit 0
fi

if ! command -v cargo >/dev/null 2>&1; then
  echo "::error::cargo not found on PATH"
  exit 1
fi

status=0
for target in aarch64-apple-darwin x86_64-apple-darwin; do
  # Not inside a pipe or a substitution that hides errors: a failing cargo
  # tree must fail the check, and `set -e` does that here.
  tree="$(cargo tree --locked --manifest-path "$manifest" --target "$target" \
    -e normal,features --prefix none --format '{p}|{f}')"
  check_tree "$tree" "$target" || status=1
done
exit "$status"
