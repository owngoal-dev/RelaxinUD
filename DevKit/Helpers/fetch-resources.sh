#!/usr/bin/env bash
# Download the packages in DevKit/Bootstrap/resources.txt into build/BootstrapResources.
# A file that already matches its SHA-256 is left alone.
#
# usage: fetch-resources.sh [name...]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUTPUT="$ROOT_DIR/build/BootstrapResources"
mkdir -p "$OUTPUT"

matches() {
    [ -f "$1" ] && [ "$(shasum -a 256 "$1" | cut -d ' ' -f 1)" = "$2" ]
}

# Look at what arrived, not at the exit code: with --retry, curl 8.14 of macOS
# returns 0 when it could not connect.
download() {
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
        --retry 3 --max-time 600 "$@"
}

while read -r name sha256 url suffix; do
    case "$name" in '' | '#'*) continue ;; esac
    [ "$#" -eq 0 ] || [[ " $* " == *" $name "* ]] || continue
    if [ "$sha256" = latest ]; then
        url="$url/releases/latest/download"
        sums="$(download "$url/SHA256SUMS" || true)"
        if [ -z "$sums" ]; then
            [ -f "$OUTPUT/$name" ] || {
                echo "error: cannot look up the newest $name" >&2
                exit 69
            }
            echo "warning: cannot look up the newest $name, using the one from an earlier build" >&2
            continue
        fi
        read -r sha256 file < <(grep -e "$suffix\$" <<<"$sums") || {
            echo "error: the newest release has no file that ends in $suffix" >&2
            exit 65
        }
        url="$url/$file"
    fi
    matches "$OUTPUT/$name" "$sha256" && continue
    file="${url##*/}"
    echo "Downloading ${file%%\?*}"
    temporary="$(mktemp "$OUTPUT/.$name.XXXXXX")"
    trap 'rm -f -- "${temporary:?}"' EXIT
    download --output "$temporary" "$url" || true
    matches "$temporary" "$sha256" || {
        echo "error: $name does not match its SHA-256" >&2
        exit 65
    }
    chmod 0644 "$temporary"
    mv -f -- "$temporary" "$OUTPUT/$name"
done <"$ROOT_DIR/DevKit/Bootstrap/resources.txt"
