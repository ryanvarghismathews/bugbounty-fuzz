#!/usr/bin/env bash
# Send a test alert (Dec 25): opens a clearly-marked test lead Issue in your private repo so GitHub
# emails you (and, with the "Bug leads" Gmail filter, your phone pings), then closes it.
#   testalert.sh send            -> opens it, prints "sent #N"
#   testalert.sh close N [secs]  -> waits secs (default 60), then closes #N
set -u
BB="${BB:-$HOME/.bugbounty}"
GH_API="${GH_API:-https://api.github.com}"
[ -f "$BB/env" ] && . "$BB/env"
note() { echo "$(date -u +%FT%TZ) test alert: $*" >> "$BB/runner.log" 2>/dev/null; }

if [ -z "${GH_TOKEN:-}" ]; then echo "failed: no GitHub token saved (run the setup again)"; exit 1; fi
repo="${ALERT_REPO:-}"
if [ -z "$repo" ]; then
    url=$(git -C "$BB/priv" remote get-url origin 2>/dev/null)
    repo=$(printf '%s' "$url" | sed -nE 's#^https://([^@/]*@)?github\.com/([^/]+/[^/]+)$#\2#p' | sed 's#\.git$##')
fi
if [ -z "$repo" ]; then echo "failed: can't tell which repo is your private one"; exit 1; fi

api() {   # api METHOD PATH [JSON] -> body, then the HTTP code on the last line
    local args=(-s -m 30 -w '\n%{http_code}' -X "$1" -H "Authorization: Bearer $GH_TOKEN"
                -H "Accept: application/vnd.github+json")
    [ -n "${3:-}" ] && args+=(-H "Content-Type: application/json" --data-binary "$3")
    curl "${args[@]}" "$GH_API/repos/$repo/issues$2" 2>/dev/null || printf '\n000'
}

case "${1:-send}" in
    send)
        when=$(date -u +"%Y-%m-%d %H:%M UTC")
        body="**This is a test alert from your laptop scanner. It is not a real bug.**

You pressed *Send test alert* in the tray. If this reached your phone, new leads will too.
This Issue closes itself in about a minute.

cc @${repo%%/*}"
        json=$(python3 -c 'import json,sys; print(json.dumps({"title": sys.argv[1], "body": sys.argv[2]}))' \
               "[TEST] Scanner test alert ($when)" "$body")
        out=$(api POST "" "$json"); code=${out##*$'\n'}; resp=${out%$'\n'*}
        if [ "$code" = 201 ]; then
            n=$(printf '%s' "$resp" | python3 -c 'import json,sys; print(json.load(sys.stdin)["number"])' 2>/dev/null)
            if [[ "$n" =~ ^[0-9]+$ ]]; then echo "sent #$n"; note "opened #$n"; exit 0; fi
            echo "failed: GitHub opened it but gave no number"; exit 1
        fi
        case "$code" in
            000) echo "failed: can't reach GitHub (no internet?)" ;;
            401) echo "failed: GitHub refused the token (expired or deleted? make a new one and run the setup again)" ;;
            403|404) echo "failed: the token can't open Issues (HTTP $code): give it Issues read and write on the private repo" ;;
            *) echo "failed: GitHub said HTTP $code" ;;
        esac
        note "failed (HTTP $code)"; exit 1
        ;;
    close)
        n="${2:-}"; secs="${3:-60}"
        if ! [[ "$n" =~ ^[0-9]+$ && "$secs" =~ ^[0-9]+$ ]]; then echo "usage: testalert.sh close N [secs]"; exit 2; fi
        sleep "$secs"
        out=$(api PATCH "/$n" '{"state":"closed","state_reason":"completed"}'); code=${out##*$'\n'}
        if [ "$code" = 200 ]; then echo "closed #$n"; note "closed #$n"; exit 0; fi
        echo "failed: couldn't close test Issue #$n (HTTP $code): close it on GitHub"; note "close #$n failed (HTTP $code)"; exit 1
        ;;
    *) echo "usage: testalert.sh send | close N [secs]"; exit 2 ;;
esac
