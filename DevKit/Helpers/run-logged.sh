#!/usr/bin/env bash
# Run a build command, show a short log of it and keep the full one in
# build/Logs/<name>.log.
#
# With VERBOSE=1, or without xcbeautify, the full log is shown. Only a terminal
# gets color: CI, a pipe and NO_COLOR get plain text.
#
# usage: run-logged.sh <name> <command> [argument...]

# The pipe is here and not in the Makefile because make 3.81 of macOS ignores
# .SHELLFLAGS: without pipefail, a failed build would count as a good one.
set -uo pipefail

[ "$#" -ge 2 ] || {
    echo "usage: $0 <name> <command> [argument...]" >&2
    exit 64
}
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
. "$ROOT_DIR/.env.sh"
NAME="$1"
shift
LOG="$ROOT_DIR/build/Logs/$NAME.log"
mkdir -p "${LOG%/*}" && : >"$LOG" || exit 73

SHORT=1
if [ "${VERBOSE:-0}" != 0 ]; then
    SHORT=0
elif ! command -v xcbeautify >/dev/null 2>&1; then
    SHORT=0
    echo "note: showing the full log, because xcbeautify is not installed (brew install xcbeautify)"
fi

# xcbeautify writes color codes into a pipe as well, unless it is told not to.
OPTIONS=(--disable-logging)
if [ ! -t 1 ] || [ -n "${CI:-}" ] || [ -n "${NO_COLOR:-}" ] || [ "${TERM:-dumb}" = dumb ]; then
    OPTIONS+=(--disable-colored-output)
fi

# Steps that say nothing about the progress of the build. A color code can stand
# between the step and the file.
NOISE='Write Auxiliary File|Copying[^ ]* Localizable\.strings|RegisterExecutionPolicyException'
NOISE+='|Emplaced /|Run script build phase .* will be run during every build'

shorten() {
    if [ "$SHORT" = 1 ]; then
        xcbeautify "${OPTIONS[@]}" | /usr/bin/sed -l -E "\\#$NOISE#d"
    else
        cat
    fi
}

# stderr goes around xcbeautify, which drops the lines it does not know. Only
# what xcodebuild says about its own internals is left out.
shorten_stderr() {
    if [ "$SHORT" = 1 ]; then
        /usr/bin/sed -l -E '/ xcodebuild\[[0-9:]+\] \[MT\] IDE/d'
    else
        cat
    fi
}

# Without this, xcodebuild holds back what it writes to a pipe.
export NSUnbufferedIO=YES

{ "$@" 2>&1 1>&3 3>&- | tee -a "$LOG" | shorten_stderr >&2; } 3>&1 | tee -a "$LOG" | shorten
STATUS=$?

if [ "$STATUS" -ne 0 ]; then
    if [ "$SHORT" = 1 ]; then
        echo
        echo "Errors in the full log:"
        grep -E -A 3 '([Ee]rror|ERROR):|\*\*\* |^Traceback' "$LOG" |
            awk 'NF && $0 != "--" && !seen[$0]++' | cut -c 1-300 | head -n 40
        echo
    fi >&2
    echo "error: $NAME failed (exit $STATUS), full log: $LOG" >&2
fi
exit "$STATUS"
