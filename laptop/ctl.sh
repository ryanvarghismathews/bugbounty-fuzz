#!/usr/bin/env bash
# Control the laptop runner: run | start | freeze | resume | stop | status | log | alert | check | testalert | bigscan | errors
#  freeze  = pause everything on the spot (no CPU, no network); RAM stays held for an instant resume
#  resume  = carry on from exactly where it froze
#  stop    = end it and free its RAM; the next start picks up from the last finished repo
#  run     = start in the foreground (the Windows tray keeps this running, hidden)
# Nothing ever starts a scan by itself: only Start in the tray (or run/start here) does.
set -u
BB="${BB:-$HOME/.bugbounty}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# The tray starts wsl.exe from a Windows folder, so commands began in /mnt/c. Nothing touched that
# folder, but WSL saw git run there and showed its "poor performance" tip (Dec 26). Start at home.
cd "$BB" 2>/dev/null || cd "$HOME" 2>/dev/null || true
PIDF="$BB/runner.pid"

# what started, stopped or paused the scanner, and why (Dec 26: it stopped saving while the owner
# was out and nothing said why). The runner adds sleep gaps; each save copies this to the private repo.
event() {
    mkdir -p "$BB" 2>/dev/null
    echo "$(date -u +%FT%TZ) $*" >> "$BB/events.log"
    if [ "$(wc -l < "$BB/events.log" 2>/dev/null || echo 0)" -gt 2000 ]; then
        tail -n 1000 "$BB/events.log" > "$BB/events.log.tmp" && mv -f "$BB/events.log.tmp" "$BB/events.log"
    fi
}
WHY="${2:-}"     # freeze/resume/start/stop may say why, e.g. "freeze battery" from the tray

pid() {
    local p
    p=$(cat "$PIDF" 2>/dev/null) || return 1
    [ -n "$p" ] && kill -0 "$p" 2>/dev/null && echo "$p"
}

state() {
    local p st
    if ! p=$(pid); then
        # Dec 28: "lost" = it was started and not stopped with Stop, but isn't running (ended from
        # outside, e.g. WSL closed with the last Ubuntu window). The tray starts it again.
        if [ -f "$BB/WANTED" ] && [ ! -f "$BB/STOPPED" ]; then echo lost; else echo stopped; fi
        return
    fi
    st=$(awk '{print $3}' "/proc/$p/stat" 2>/dev/null)
    if [ "$st" = "T" ] || [ -f "$BB/FROZEN" ]; then echo frozen; else echo running; fi
}

case "${1:-status}" in
    run)
        if pid >/dev/null; then echo "already running"; exit 0; fi
        event "start${WHY:+ ($WHY)}"
        rm -f "$BB/STOPPED" "$BB/FROZEN"      # pressing Start means scan now
        touch "$BB/WANTED"
        mkdir -p "$BB/tmp"
        exec setsid --wait "$HERE/runner.sh"
        ;;
    start)
        if pid >/dev/null; then echo "already running"; exit 0; fi
        event "start${WHY:+ ($WHY)}"
        rm -f "$BB/STOPPED" "$BB/FROZEN"
        touch "$BB/WANTED"
        mkdir -p "$BB/tmp"
        setsid "$HERE/runner.sh" >/dev/null 2>&1 < /dev/null &
        sleep 1; state
        ;;
    freeze)
        [ -f "$BB/FROZEN" ] || event "freeze (${WHY:-pressed Freeze})"
        touch "$BB/FROZEN"
        if p=$(pid); then kill -STOP -- "-$p" 2>/dev/null; fi
        echo frozen
        ;;
    resume)
        [ -f "$BB/FROZEN" ] && event "resume (${WHY:-pressed Resume})"
        [ -f "$BB/.alive" ] && date +%s > "$BB/.alive"     # a freeze is not a sleep gap
        rm -f "$BB/FROZEN"
        if p=$(pid); then kill -CONT -- "-$p" 2>/dev/null; fi
        state
        ;;
    stop)
        pid >/dev/null && event "stop (${WHY:-pressed Stop})"
        touch "$BB/STOPPED"
        rm -f "$BB/FROZEN" "$BB/WANTED"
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
    errors) cat "$BB/errors.log.1" "$BB/errors.log" 2>/dev/null | tail -n "${2:-40}" ;;   # error lines, kept apart from the trimmed log
    check) exec "$HERE/selfcheck.sh" ;;
    testalert) shift; exec "$HERE/testalert.sh" "$@" ;;   # works whether the scanner runs or not
    bigscan)   # "Run big scan now": queue a big (deep) batch for both pipelines
        if [ "${2:-}" = status ]; then [ -s "$BB/DEEP_NOW" ] && echo queued; exit 0; fi
        if [ -s "$BB/DEEP_NOW" ]; then echo "big scan already queued"; exit 0; fi
        printf 'main\nfb\n' > "$BB/DEEP_NOW"
        case "$(state)" in
            running) echo "big scan queued: it starts after the current batch" ;;
            frozen)  echo "big scan queued: press Resume to begin" ;;
            *)       echo "big scan queued: starting" ;;
        esac
        ;;
    sync-tray)   # copy the newest tray.ps1 to Windows (used after code updates; takes effect at next login)
        command -v cmd.exe >/dev/null 2>&1 || { echo "not on Windows"; exit 0; }
        appdata=$(cmd.exe /c "echo %APPDATA%" 2>/dev/null | tr -d '\r')
        [ -n "$appdata" ] || { echo "can't find Windows AppData"; exit 1; }
        dest="$(wslpath "$appdata")/BugBountyScanner/tray.ps1"
        [ -d "$(dirname "$dest")" ] || { echo "tray not installed (run the setup)"; exit 1; }
        if cmp -s "$HERE/tray.ps1" "$dest"; then echo "tray up to date"
        else cp -f "$HERE/tray.ps1" "$dest" && echo "tray updated: close the icon and start it again, or restart Windows"; fi
        ;;
    wslconfig)   # write the 2 GB / 2 core limits and the give-memory-back setting into Windows' .wslconfig
        command -v cmd.exe >/dev/null 2>&1 || { echo "not on Windows"; exit 0; }
        prof=$(cmd.exe /c "echo %USERPROFILE%" 2>/dev/null | tr -d '\r')
        [ -n "$prof" ] || { echo "can't find your Windows user folder"; exit 1; }
        wc="$(wslpath "$prof")/.wslconfig"
        if [ -f "$wc" ] && ! grep -q 'BugBountyScanner' "$wc"; then cp -f "$wc" "$wc.before-scanner"; fi
        python3 "$HERE/wslconfig.py" "$wc" && echo "It takes effect after: wsl --shutdown (in PowerShell)"
        ;;
    events)   # when it started, stopped, froze or slept, and why
        tail -n "${2:-30}" "$BB/events.log" 2>/dev/null ;;
    usage)   # peak RAM and CPU: last batch and the highest seen, per tool, for both pipelines
        exec python3 "$HERE/usage.py" "$BB/scan/state" "$BB/runner.log" ;;
    drill)   # planted-bug test: scans a hidden test repo with the real tools and judge, opens nothing
        shift; exec "$HERE/drill.sh" "$@" ;;
    benchmark)   # before/after: scans one repo with the old settings, then the new ones
        shift; exec "$HERE/benchmark.sh" "$@" ;;
    *) echo "usage: ctl.sh run|start|freeze|resume|stop|status|log|alert|check|testalert|sync-tray|bigscan|errors|wslconfig|usage|events|drill|benchmark"; exit 2 ;;
esac
