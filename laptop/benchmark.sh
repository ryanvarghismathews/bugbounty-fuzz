#!/usr/bin/env bash
# "Before/after test": scans one repo with the old memory settings, then the new ones (no AI tokens).
# Runs only while the scanner is stopped, so the two never share the 2 GB at once.
set -u
BB="${BB:-$HOME/.bugbounty}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${PY:-$BB/venv/bin/python3}"; [ -x "$PY" ] || PY=python3
st=$("$HERE/ctl.sh" status 2>/dev/null)
case "$st" in running|frozen*) echo "The scanner is on. Stop it first (right-click the dot, Stop), then run the test."; exit 1 ;; esac
# shellcheck disable=SC1091
[ -f "$BB/env" ] && . "$BB/env"
export PATH="$BB/bin:$BB/codeql:$PATH" MALLOC_ARENA_MAX="${MALLOC_ARENA_MAX:-2}" \
       SEMGREP_MAX_MEMORY_MB="${SEMGREP_MAX_MEMORY_MB:-1000}" CODEQL_ENABLED="${CODEQL_ENABLED:-1}" \
       CODEQL_RAM_MB="${CODEQL_RAM_MB:-1300}"
mkdir -p "$BB/tmp"
"$PY" "$BB/scan/laptop/benchmark.py" --pub "$BB/scan" --work "$BB/tmp/bench" "$@"
rc=$?
exit $rc
