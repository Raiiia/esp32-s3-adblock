#!/usr/bin/env bash
set -euo pipefail

if [ $# -lt 1 ] || [ $# -gt 2 ] || { [ $# -eq 2 ] && [ "$2" != --rebuild ]; }; then
  echo "usage: $0 <out.bin> [--rebuild]" >&2
  exit 2
fi
out="$1"
rebuild="${2:-}"
root="$(cd "$(dirname "$0")/.." && pwd)"
repo="${GITHUB_REPOSITORY:-denzilrdz/esp32-s3-adblock}"
owner="$(printf '%s' "${repo%%/*}" | tr '[:upper:]' '[:lower:]')"
pages_url="https://${owner}.github.io/${repo#*/}/blocklist.bin"
legacy_url="https://github.com/denzilrdz/esp32-s3-adblock/releases/download/blocklist/blocklist.bin"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

check() {
  local size
  size=$(wc -c <"$1" | tr -d ' ')
  [ "$(head -c 4 "$1")" = ADBL ] &&
    [ $(((size - 32 - 4 * 65537) % 4)) -eq 0 ] &&
    [ "$size" -gt $((32 + 4 * 65537 + 4 * 50000)) ] &&
    [ "$size" -lt 3900000 ]
}

fetch() {
  curl -sSL --retry 3 --max-time 120 -w '%{http_code}' -o "$2" "$1" || echo 000
}

published=""
fallback=""
code=$(fetch "${pages_url}?t=$(date +%s)" "$tmp/published.bin")
if [ "$code" = 200 ] && check "$tmp/published.bin"; then
  published="$tmp/published.bin"
  echo "published list: $pages_url ($(wc -c <"$published" | tr -d ' ') bytes)"
else
  echo "no usable list at $pages_url (HTTP $code)" >&2
  if [ "$code" != 404 ] && [ -z "$rebuild" ]; then
    echo "not carrying the frozen release list over a Pages failure" >&2
    exit 1
  fi
  code=$(fetch "$legacy_url" "$tmp/fallback.bin")
  if [ "$code" = 200 ] && check "$tmp/fallback.bin"; then
    fallback="$tmp/fallback.bin"
    echo "fallback list: $legacy_url ($(wc -c <"$fallback" | tr -d ' ') bytes)"
  else
    echo "no usable list at $legacy_url (HTTP $code)" >&2
  fi
fi

changed=true
if [ -z "$rebuild" ]; then
  src="${published:-$fallback}"
  [ -n "$src" ] || {
    echo "no published blocklist to carry over" >&2
    exit 1
  }
  cp "$src" "$out"
else
  python3 "$root/tools/build_blocklist.py" "$tmp/new.bin"
  check "$tmp/new.bin" || {
    echo "built list fails the sanity checks" >&2
    exit 1
  }
  if [ -n "$published" ] && cmp -s -i 24 "$tmp/new.bin" "$published"; then
    echo "blocklist unchanged"
    changed=false
    cp "$published" "$out"
  else
    cp "$tmp/new.bin" "$out"
  fi
fi
echo "changed=$changed" >>"${GITHUB_OUTPUT:-/dev/null}"
entries=$((($(wc -c <"$out" | tr -d ' ') - 32 - 4 * 65537) / 4))
echo "blocklist: $entries entries -> $out (changed=$changed)"
