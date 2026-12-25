#!/usr/bin/env bash
# Control the laptop runner: run | start | freeze | resume | stop | status | log | alert | check | testalert
#  freeze  = pause everything on the spot (no CPU, no network); RAM stays held for an instant resume
#  resume  = carry on from exactly where it froze
#  stop    = end it and free its RAM; the next start picks up from the last finished repo
#  run     = start in the foreground (the Windows tray keeps this running, hidden)
# Nothing ever starts a scan by itself: only Start in the tray (or run/start here) does.
set -u
BB="${BB:-$HOME/.bugbounty}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PIDF="$BB/runner.pid"

pid() {
    local p
    p=$(cat "$PIDF" 2>/dev/null) || return 1
    [ -n "$p" ] && kill -0 "$p" 2>/dev/null && echo "$p"
}

state() {
    local p st
    if ! p=$(pid); then echo stopped; return; fi
    st=$(awk '{print $3}' "/proc/$p/stat" 2>/dev/null)
    if [ "$st" = "T" ] || [ -f "$BB/FROZEN" ]; then echo frozen; else echo running; fi
}

case "${1:-status}" in
    run)
        if pid >/dev/null; then echo "already running"; exit 0; fi
        rm -f "$BB/STOPPED" "$BB/FROZEN"      # pressing Start means scan now
        mkdir -p "$BB/tmp"
        exec setsid --wait "$HERE/runner.sh"
        ;;
    start)
        if pid >/dev/null; then echo "already running"; exit 0; fi
        rm -f "$BB/STOPPED" "$BB/FROZEN"
        mkdir -p "$BB/tmp"
        setsid "$HERE/runner.sh" >/dev/null 2>&1 < /dev/null &
        sleep 1; state
        ;;
    freeze)
        touch "$BB/FROZEN"
        if p=$(pid); then kill -STOP -- "-$p" 2>/dev/null; fi
        echo frozen
        ;;
    resume)
        rm -f "$BB/FROZEN"
        if p=$(pid); then kill -CONT -- "-$p" 2>/dev/null; fi
        state
        ;;
    stop)
        touch "$BB/STOPPED"
        rm -f "$BB/FROZEN"
        if p=$(pid); then
            kill -CONT -- "-$p" 2>/dev/null
            kill -TERM -- "-$p" 2>/dev/null
            for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$p" 2>/dev/null || break; sleep 1; done
            kill -KILL -- "-$p" 2>/dev/null
        fi
        rm -f "$PIDF"
        echo stopped
        ;;
    status) state ;;
    log) tail -n "${2:-40}" "$BB/runner.log" 2>/dev/null ;;
    alert) cat "$BB/ALERT" 2>/dev/null ;;          # empty = nothing needs you
    check) exec "$HERE/selfcheck.sh" ;;
    testalert) shift; exec "$HERE/testalert.sh" "$@" ;;   # works whether the scanner runs or not
    *) echo "usage: ctl.sh run|start|freeze|resume|stop|status|log|alert|check|testalert"; exit 2 ;;
esac
