#!/usr/bin/env bash
# Download the files in DevKit/Bootstrap/resources.txt into build/BootstrapResources.
# A file that already matches its SHA-256 is left alone.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUTPUT="$ROOT_DIR/build/BootstrapResources"
mkdir -p "$OUTPUT"

matches() {
    [ -f "$1" ] && [ "$(shasum -a 256 "$1" | cut -d ' ' -f 1)" = "$2" ]
}

while read -r name sha256 url; do
    case "$name" in '' | '#'*) continue ;; esac
    matches "$OUTPUT/$name" "$sha256" && continue
    echo "Downloading $name"
    temporary="$(mktemp "$OUTPUT/.$name.XXXXXX")"
    trap 'rm -f -- "${temporary:?}"' EXIT
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
        --retry 3 --output "$temporary" "$url"
    matches "$temporary" "$sha256" || {
        echo "error: $name does not match its SHA-256 in DevKit/Bootstrap/resources.txt" >&2
        exit 65
    }
    chmod 0644 "$temporary"
    mv -f -- "$temporary" "$OUTPUT/$name"
done <"$ROOT_DIR/DevKit/Bootstrap/resources.txt"
