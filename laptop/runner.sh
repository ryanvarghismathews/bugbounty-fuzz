#!/usr/bin/env bash
# Laptop runner (Dec 23): does what the GitHub Actions pipelines did, on the owner's laptop.
# One pass = a scan batch for each pipeline (main orgs, then facebookresearch), then the private
# import (judge, open lead Issues, review folder) and a push of the private repo. Runs until
# stopped. Freeze/resume/stop come from ctl.sh (signals to this process group).
#
# Layout (made by bootstrap.sh):  $BB/scan  public repo clone (scanner code + scan progress)
#                                 $BB/priv  private repo clone (import, Issues, reports)
#                                 $BB/env   keys (chmod 600)   $BB/age.key / age.pub  drop key
set -u
BB="${BB:-$HOME/.bugbounty}"
# new code (Dec 27): bash keeps running the runner it started with, so a pulled runner.sh (new
# settings, new one-time tests) did nothing until someone pressed Stop and Start. After a pull that
# changes this file, the runner restarts itself in place (same process, so the tray keeps it) with
# the environment it was first started with, so the new file's defaults apply.
RUNNER_SELF="$(readlink -f "${BASH_SOURCE[0]}")"
RUNNER_MD5="$(md5sum < "$RUNNER_SELF" | cut -c1-32)"
if [ -z "${RUNNER_REEXEC:-}" ]; then
    mkdir -p "$BB" && export -p | grep -vE '^declare -[a-zA-Z-]* (SHELLOPTS|BASHOPTS|RUNNER_REEXEC)(=|$)' > "$BB/.runner_env0"
fi
SCAN="$BB/scan"
PRIV="$BB/priv"
LOG="$BB/runner.log"
ERRLOG="$BB/errors.log"                 # error and alert lines only, kept apart so trimming the log never loses them
LOG_MAX="${LOG_MAX:-5000000}"           # runner.log + one older copy stay under 10 MB (Dec 26)
ERRLOG_MAX="${ERRLOG_MAX:-1000000}"
ERR_RE='ALERT|[Ee]rror|ERROR|fatal|[Ff]ailed|refused|Traceback|HTTP [45][0-9][0-9]|denied|not allowed|limit reached'
PASS_SLEEP="${PASS_SLEEP:-120}"       # pause between passes
IDLE_SLEEP="${IDLE_SLEEP:-1800}"      # pause when a pass found nothing new to scan
# Batches (owner's choices, Dec 23-24). All times count only running time: a freeze or a sleeping
# laptop doesn't use them up (see run_limited).
#  normal: after 20 min no new repo starts, but the one it's on may finish (safety cap: 60 more min)
#  deep:   only when you choose "Run big scan now" in the tray (Dec 25: manual only): 90 min per
#          pipeline for the heavy checks (full-history secret scan, CodeQL on medium repos).
#          The request is $BB/DEEP_NOW, one pipeline per line; each line goes once its batch ends.
SCAN_BUDGET="${SCAN_BUDGET:-1200}"
BATCH_LIMIT="${BATCH_LIMIT:-$((SCAN_BUDGET + 3600))}"
DEEP_BUDGET="${DEEP_BUDGET:-3600}"
DEEP_LIMIT="${DEEP_LIMIT:-5400}"
ALERT_AFTER="${ALERT_AFTER:-3}"       # same failure this many passes in a row -> tray turns red
PY="${PY:-$BB/venv/bin/python3}"
[ -x "$PY" ] || PY=python3

# shellcheck disable=SC1091
[ -f "$BB/env" ] && . "$BB/env"
export PATH="$BB/bin:$BB/codeql:$PATH"
# git needs a name for the commits that a rebase or an autostash makes. WSL has none by default, so
# every save failed with "empty ident name" once GitHub had newer commits (seen Dec 26).
: "${GIT_AUTHOR_NAME:=laptop-runner}" "${GIT_AUTHOR_EMAIL:=laptop-runner@users.noreply.github.com}"
: "${GIT_COMMITTER_NAME:=$GIT_AUTHOR_NAME}" "${GIT_COMMITTER_EMAIL:=$GIT_AUTHOR_EMAIL}"
export GIT_AUTHOR_NAME GIT_AUTHOR_EMAIL GIT_COMMITTER_NAME GIT_COMMITTER_EMAIL
# laptop limits (see the owner's guide): one repo on disk at a time, small CodeQL budget
export MAX_REPO_MB="${MAX_REPO_MB:-1000}" MIN_FREE_GB_CLONE="${MIN_FREE_GB_CLONE:-3}"
export MIN_FREE_GB_FULLCLONE="${MIN_FREE_GB_FULLCLONE:-5}" CODEQL_ENABLED="${CODEQL_ENABLED:-1}"
export CODEQL_RAM_MB="${CODEQL_RAM_MB:-1300}"
# RAM (Dec 26): glibc gives each thread its own memory pool by default, which leaves memory held
# but unused; 2 pools is plenty for these tools and costs no measurable time. Semgrep skips a single
# file that would need over 1000 MB (logged) instead of using up the whole 2 GB.
export MALLOC_ARENA_MAX="${MALLOC_ARENA_MAX:-2}" SEMGREP_MAX_MEMORY_MB="${SEMGREP_MAX_MEMORY_MB:-1000}"
# big repos (Dec 26): a download gets up to 15 minutes; if it still fails or is too big, one more
# try leaves out files over 2 MB (models, data, images), so the repo is scanned instead of skipped
export CLONE_TIMEOUT_S="${CLONE_TIMEOUT_S:-900}" CLONE_SLIM_RETRY="${CLONE_SLIM_RETRY:-1}"
# big repos (Dec 28, owner's choice): any repo over 1 GB is downloaded as code and config only, up to
# 3 GB, when at least 6 GB of disk is free. If that fails too, its dependency files are read straight
# from GitHub, so the unclaimed-package checks still run. Leads outside Meta's listed orgs stay
# marked "ask Meta first".
export BIG_REPO_MB="${BIG_REPO_MB:-3000}" MIN_FREE_GB_BIG="${MIN_FREE_GB_BIG:-6}"
# CodeQL (Dec 26): its query engine always takes at least 1.25 GB of Java heap. These Java settings
# hand back heap it isn't using and use the lighter compiler: 13-31% lower peak on Python repos at
# the same speed, 8% on large JavaScript repos for a few seconds more, identical results.
export CODEQL_JAVA_OPTS="${CODEQL_JAVA_OPTS--XX:MaxHeapFreeRatio=20 -XX:MinHeapFreeRatio=5 -XX:G1PeriodicGCInterval=1000 -XX:TieredStopAtLevel=1}"
# CodeQL memory cap (Dec 28): 800 MB for every CodeQL Java process, for up to 15 MB of source; peak
# 1.35-1.43 GB -> 0.96-1.03 GB, 0-7% slower, same results. A step that fails under it runs once more
# without it.
export CODEQL_HEAP_CAP_MB="${CODEQL_HEAP_CAP_MB:-800}"
# repos under 1 MB of code get 500 MB (measured: peak 697-942 -> 570-638 MB, same results)
export CODEQL_HEAP_CAP_SMALL_MB="${CODEQL_HEAP_CAP_SMALL_MB:-500}"
# semgrep (Dec 26): skip rule packs for languages the repo doesn't have (they can't match there)
export SEMGREP_PACKS_BY_LANG="${SEMGREP_PACKS_BY_LANG:-1}"
settings_from_trials() {   # a trial on this laptop that saw different findings turns its setting off
    [ -f "$BB/.codeql_java_off" ] && export CODEQL_JAVA_OPTS="" CODEQL_HEAP_CAP_MB=""
    [ -f "$BB/.semgrep_by_lang_off" ] && export SEMGREP_PACKS_BY_LANG=0
    return 0
}
settings_from_trials

echo $$ > "$BB/runner.pid"
# Dec 28: say what ended it. Stop in the tray (ctl.sh stop) leaves $BB/STOPPED first; anything else is
# a signal from outside, e.g. WSL or its window closing (it stopped 2 minutes into a scan and the
# log only said "stopping")
on_stop() {
    local how="$1" who
    if [ -f "$BB/STOPPED" ]; then who="Stop was pressed"
    else who="stopped from outside the scanner ($how: WSL shut down, its window closed, or Windows ended it; Linux init: $(cat /proc/1/comm 2>/dev/null || echo ?)), not by Stop"; fi
    echo "[runner] $(date -u +%FT%TZ) stopping ($who)" >> "$LOG"
    echo "$(date -u +%FT%TZ) runner ended cleanly: $who" >> "$BB/events.log"
    rm -f "$BB/.alive"
    type save_errors >/dev/null 2>&1 && save_errors
    rm -f "$BB/runner.pid"
    exit 0
}
trap 'on_stop TERM' TERM
trap 'on_stop INT' INT
trap 'on_stop HUP' HUP

say() { echo "[runner] $(date -u +%FT%TZ) $*" >> "$LOG"; }

# ---- why it stopped saving (Dec 26). events.log gets start/stop/freeze lines from ctl.sh; here the
# runner adds the gaps it notices: the clock jumping ahead means Windows slept or WSL was paused.
ev() { echo "$(date -u +%FT%TZ) $*" >> "$BB/events.log"; }
ALIVE="$BB/.alive"
tick() {   # call often: notes a gap of over GAP_S seconds since the last call
    local now last
    now=$(date +%s)
    last=$(cat "$ALIVE" 2>/dev/null || echo "$now")
    if [ $((now - last)) -gt "${GAP_S:-300}" ] && [ ! -f "$BB/FROZEN" ]; then
        ev "gap: no running time for $(( (now - last) / 60 )) min (from $(date -u -d "@$last" +%H:%MZ)): the laptop slept, the lid was closed or WSL was paused"
    fi
    echo "$now" > "$ALIVE"
}

save_errors() {   # copy new error lines from the log into errors.log (it reads on from where it stopped)
    local pos size
    [ -f "$LOG" ] || return 0
    size=$(stat -c %s "$LOG" 2>/dev/null || echo 0)
    pos=$(cat "$BB/.errpos" 2>/dev/null || echo 0)
    [ "$pos" -le "$size" ] 2>/dev/null || pos=0
    tail -c +$((pos + 1)) "$LOG" | grep -aE "$ERR_RE" | sed "s/^/[$(date -u +%FT%TZ)] /" >> "$ERRLOG" || true
    echo "$size" > "$BB/.errpos"
    if [ "$(stat -c %s "$ERRLOG" 2>/dev/null || echo 0)" -gt "$ERRLOG_MAX" ]; then mv -f "$ERRLOG" "$ERRLOG.1"; fi
}

rotate_log() {
    save_errors                 # first, so no error line is lost with the old log
    if [ -f "$LOG" ] && [ "$(stat -c %s "$LOG" 2>/dev/null || echo 0)" -gt "$LOG_MAX" ]; then
        mv -f "$LOG" "$LOG.1"
        echo 0 > "$BB/.errpos"
    fi
}

clear_pip_cache_once() {   # setup's download cache is not needed after installing (Dec 26)
    [ -f "$BB/.pip_cache_cleared" ] && return 0
    rm -rf "${PIP_CACHE_DIR:-$HOME/.cache/pip}"
    touch "$BB/.pip_cache_cleared"
    say "cleared Python's setup download cache"
}

prune_drops() {   # result files whose findings are already in the private repo are not needed here
    "$PY" - "$PRIV/state/state.json" "$BB/drops" >> "$LOG" 2>&1 <<'PY' || true
import json, pathlib, sys
try:
    s = json.loads(pathlib.Path(sys.argv[1]).read_text())
except (OSError, ValueError):
    sys.exit(0)                       # no import record yet: delete nothing
saved = set(s.get("imported_drops", [])) | set(s.get("bad_drops", []))
n = 0
for p in pathlib.Path(sys.argv[2]).glob("*.age"):
    if p.name in saved:
        p.unlink()
        n += 1
if n:
    print(f"[runner] deleted {n} result file(s) already saved in the private repo")
PY
}

# ---- alerts: a problem that repeats ALERT_AFTER passes in a row is written to $BB/ALERT, which the
# tray shows as a red icon and a Windows pop-up. It clears by itself once that step works again.
note_fail() {   # $1 = key, $2 = message for the owner
    local n
    n=$(( $(cat "$BB/.fail-$1" 2>/dev/null || echo 0) + 1 ))
    echo "$n" > "$BB/.fail-$1"
    if [ "$n" -ge "$ALERT_AFTER" ]; then
        grep -qxF "$2" "$BB/ALERT" 2>/dev/null || echo "$2" >> "$BB/ALERT"
        say "ALERT: $2"
    fi
}
note_ok() {     # $1 = key, $2 = the message it raised
    rm -f "$BB/.fail-$1"
    if [ -f "$BB/ALERT" ]; then
        grep -vxF "$2" "$BB/ALERT" > "$BB/ALERT.tmp" || true
        if [ -s "$BB/ALERT.tmp" ]; then mv -f "$BB/ALERT.tmp" "$BB/ALERT"; else rm -f "$BB/ALERT" "$BB/ALERT.tmp"; fi
    fi
}
MSG_PUSH="Can't save results to GitHub. Your GitHub token may have expired: make a new one and run the setup again."
MSG_PUSH_OTHER="Can't save results to GitHub (the token is fine). Choose Show recent log on the dot to see why."
MSG_IMPORT="Can't open lead Issues on GitHub. Your GitHub token may have expired or lost the Issues permission."
MSG_GROQ="Groq keeps refusing your keys. Check them at console.groq.com and run the setup again with ASK_KEYS=1."

# ---- run a command with a limit that counts only running time. This watchdog is in the same
# process group, so a freeze or a sleeping laptop stops its clock too.
kill_tree() {
    local c
    for c in $(pgrep -P "$1" 2>/dev/null); do kill_tree "$c" "$2"; done
    kill "-$2" "$1" 2>/dev/null
}
run_limited() {   # $1 = seconds of running time; the rest = command. Returns its exit code (124 = limit hit)
    local limit="$1" pid used=0 step=5
    shift
    "$@" &
    pid=$!
    while kill -0 "$pid" 2>/dev/null; do
        sleep "$step"
        tick
        used=$((used + step))
        if [ "$used" -ge "$limit" ]; then
            say "batch limit reached after ${used}s of running time; ending it"
            kill_tree "$pid" TERM
            for _ in $(seq 1 30); do kill -0 "$pid" 2>/dev/null || break; sleep 2; done
            kill_tree "$pid" KILL
            wait "$pid" 2>/dev/null
            return 124
        fi
    done
    wait "$pid"
}

nap() {   # sleep in short steps, so a sleeping laptop shows up as a gap
    local left="$1"
    while [ "$left" -gt 0 ]; do sleep $(( left < 30 ? left : 30 )); left=$((left - 30)); tick; done
}

wait_if_frozen() {
    # a freeze made while nothing ran (or kept over a restart) is a flag file
    while [ -f "$BB/FROZEN" ]; do sleep 20; date +%s > "$ALIVE"; done   # frozen on purpose: no gap
}

update_code() {
    # pull new scanner code at most every 6 hours; local progress files stay (autostash)
    local stamp="$BB/.last_pull" now
    now=$(date +%s)
    if [ ! -f "$stamp" ] || [ $((now - $(cat "$stamp"))) -gt "${PULL_EVERY:-21600}" ]; then
        git -C "$SCAN" pull -q --rebase --autostash >> "$LOG" 2>&1 || { git -C "$SCAN" rebase --abort >/dev/null 2>&1; say "scan repo pull failed; using current code"; }
        git -C "$PRIV" pull -q --rebase --autostash >> "$LOG" 2>&1 || { git -C "$PRIV" rebase --abort >/dev/null 2>&1; say "private repo pull failed; using current copy"; }
        echo "$now" > "$stamp"
        "$SCAN/laptop/ctl.sh" sync-tray >> "$LOG" 2>&1 || true    # tray fixes reach Windows too (next login)
        if [ "$(md5sum < "$RUNNER_SELF" | cut -c1-32)" != "$RUNNER_MD5" ]; then
            ev "runner restarted to use new scanner code"
            say "runner.sh changed: restarting with the new code"
            shopt -s execfail
            exec env -i RUNNER_REEXEC=1 bash -c '. "$1" 2>/dev/null; exec bash "$2"' _ "$BB/.runner_env0" "$RUNNER_SELF"
            say "restart failed; carrying on with the old code"
        fi
    fi
}

run_pending_tests() {
    # Once per id in laptop/drill/RUN_ONCE (Dec 26, the owner asked for the before/after test and
    # the drill to be run while they were out): runs between batches, so only one scan uses the RAM
    # at a time. Results go to the private repo (state/laptop/), which the next save pushes.
    # The file holds an id, then which tests to run (default: both), e.g. "2026-12-27 benchmark".
    local want have out="$PRIV/state/laptop" line which
    line=$(head -n 1 "$SCAN/laptop/drill/RUN_ONCE" 2>/dev/null)
    want=$(echo "$line" | awk '{print $1}')
    which=$(echo "$line" | cut -s -d' ' -f2-)
    [ -n "$which" ] || which="benchmark drill"
    [ -n "$want" ] || return 0
    have=$(cat "$BB/.tests_done" 2>/dev/null)
    [ "$want" = "$have" ] && return 0
    mkdir -p "$out" "$BB/tmp"
    say "one-time tests start ($want): $which"
    case " $which " in *" benchmark "*)
        run_limited 3600 nice -n 19 "$PY" "$SCAN/laptop/benchmark.py" --pub "$SCAN" --work "$BB/tmp" > "$out/benchmark.txt" 2>&1 ;;
    esac
    # a trial that finds any difference in findings switches its setting back off on this laptop
    # (exit 1 = different results); the file stays until removed, and the reason is in events.log
    case " $which " in *" codeqltrial "*)
        run_limited 3600 nice -n 19 "$PY" "$SCAN/laptop/codeql_trial.py" --pub "$SCAN" --work "$BB/tmp" > "$out/codeql_trial.txt" 2>&1
        if [ $? = 1 ]; then touch "$BB/.codeql_java_off"; ev "CodeQL trial found different results: lighter Java settings and memory cap switched off"; fi ;;
    esac
    case " $which " in *" semgreptrial "*)
        run_limited 3600 nice -n 19 "$PY" "$SCAN/laptop/semgrep_trial.py" --pub "$SCAN" --work "$BB/tmp" > "$out/semgrep_trial.txt" 2>&1
        if [ $? = 1 ]; then touch "$BB/.semgrep_by_lang_off"; ev "semgrep trial found different results: all rule packs again"; fi ;;
    esac
    settings_from_trials
    case " $which " in *" drill "*)
        run_limited 3600 nice -n 19 "$PY" "$SCAN/laptop/drill.py" --pub "$SCAN" --work "$BB/tmp" \
            --out "$BB/drill-result.txt" > "$out/drill.txt" 2>&1 ;;
    esac
    echo "$want" > "$BB/.tests_done"
    say "one-time tests finished ($which)"
    # Dec 28: save the results now, not only after the next scan round, so a stop can't lose them
    import_and_push
}

state_sig() {   # what this pipeline's scan progress looks like, leaving out the per-batch timestamps
    # (Dec 27): last_run, health and usage_last change on every batch, so a batch with nothing to
    # scan still looked like progress and the runner went round every 2 minutes all night
    "$PY" -c '
import hashlib, json, sys
try:
    s = json.load(open(sys.argv[1]))
except Exception:
    s = {}
if isinstance(s, dict):
    for k in ("last_run", "health", "usage_last"):
        s.pop(k, None)
print(hashlib.md5(json.dumps(s, sort_keys=True).encode()).hexdigest())' "$SCAN/state/$STATE_FILE" 2>/dev/null
}

scan_batch() {   # $1 = pipeline name: main | fb; LIGHT=1 = the weekly light recheck instead of the backlog
    local p="$1" d extra bt blog state_before state_after work="--backlog"
    [ "${LIGHT:-0}" = 1 ] && work="--light-recheck"
    if [ "$p" = "fb" ]; then
        export ORGS="facebookresearch" STATE_FILE="state_fb.json" TOKEN_POOL="code-scan-fb" PROGRESS_FILE="backlog_progress-fb.txt"
    else
        export ORGS="facebookincubator,meta-llama,facebook,meta" STATE_FILE="state.json" TOKEN_POOL="code-scan" PROGRESS_FILE="backlog_progress.txt"
    fi
    d=$(date -u +%F)
    # the org crawl (repo list refresh) once a day per pipeline; other batches are backlog-only
    if [ "$(cat "$BB/.orgs-$p" 2>/dev/null)" = "$d" ]; then extra="--skip-orgs"; else extra=""; fi
    # a big scan you asked for (tray: "Run big scan now"). It always includes the org crawl,
    # because the history scan only runs then.
    local kind=normal budget="$SCAN_BUDGET" limit="$BATCH_LIMIT" hist=0 cq_src=15 cq_t=420
    if grep -qx "$p" "$BB/DEEP_NOW" 2>/dev/null; then
        kind=deep budget="$DEEP_BUDGET" limit="$DEEP_LIMIT" hist=1800 cq_src=60 cq_t=1500 extra=""
    fi
    # variant hunting (copies of fixed or confirmed bugs, GitHub code search) once a day, with the
    # main pipeline's org crawl; every other batch skips it (Dec 28: it never ran on the laptop)
    local variants="--skip-variants"
    [ "$p" = main ] && [ -z "$extra" ] && [ "${LIGHT:-0}" != 1 ] && variants=""
    bt="$BB/tmp/scanbatch"
    blog="$BB/tmp/batch-$p.log"
    rm -rf "${BB:?}/tmp/scanbatch" "${SCAN:?}/.work" "${SCAN:?}/reports"
    mkdir -p "$bt"
    state_before=$(state_sig)
    # snapshot, so a failed encrypt can undo just this batch (the laptop never commits scan state)
    cp -f "$SCAN/state/$STATE_FILE" "$BB/tmp/$STATE_FILE.before" 2>/dev/null || rm -f "$BB/tmp/$STATE_FILE.before"
    say "scan $p start${extra:+ (backlog only)}$([ "$kind" = deep ] && echo " (deep batch)")"
    run_limited "$limit" bash -c 'cd "$1" && shift && exec "$@"' _ "$SCAN" \
        env -u GITHUB_TOKEN GITHUB_STEP_SUMMARY=/dev/null TMPDIR="$bt" BATCH_SECONDS="$budget" \
        HISTORY_LATEST_START_S="$hist" CODEQL_MAX_SOURCE_MB="${CODEQL_MAX_SOURCE_MB:-$cq_src}" \
        VARIANT_SEEDS_FILE="$PRIV/variant_seeds.txt" \
        CODEQL_TIMEOUT_S="${CODEQL_TIMEOUT_S:-$cq_t}" \
        nice -n 19 ionice -c3 "$PY" scan.py $work --no-issues $variants $extra --date "$d" > "$blog" 2>&1
    # Groq refusing a key (401 = bad or revoked key; a 429 rate limit is normal and not an alert)
    if grep -qE "AI HTTP 401|exhausted \(401\)|unusable \(HTTP 401\)|invalid_api_key" "$blog"; then
        note_fail groq "$MSG_GROQ"
    elif grep -qE "deep-read|AI " "$blog"; then
        note_ok groq "$MSG_GROQ"
    fi
    [ -z "$extra" ] && echo "$d" > "$BB/.orgs-$p"
    if [ "$kind" = deep ]; then   # done with this pipeline's big scan (a Stop exits before here, so it stays queued)
        grep -vx "$p" "$BB/DEEP_NOW" > "$BB/DEEP_NOW.tmp" 2>/dev/null || true
        if [ -s "$BB/DEEP_NOW.tmp" ]; then mv -f "$BB/DEEP_NOW.tmp" "$BB/DEEP_NOW"
        else rm -f "$BB/DEEP_NOW" "$BB/DEEP_NOW.tmp"; say "big scan finished"; fi
    fi
    # Dec 28: also when there are only watch-list leads, so they reach the review pack
    if ls "$SCAN/reports/$d"/F*/ >/dev/null 2>&1 || \
            grep -q '"watch": \[ *{' "$SCAN/reports/$d/findings.json" 2>/dev/null || \
            "$PY" -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get("watch") else 1)' \
                "$SCAN/reports/$d/findings.json" 2>/dev/null; then
        if ! ( cd "$SCAN" && "$PY" scanner/encrypt_out.py "reports/$d" "$BB/age.pub" "$BB/drops" "$blog" >> "$LOG" 2>&1 ); then
            say "encrypt failed; putting $p progress back so these findings are found again"
            if [ -f "$BB/tmp/$STATE_FILE.before" ]; then cp -f "$BB/tmp/$STATE_FILE.before" "$SCAN/state/$STATE_FILE"
            else rm -f "$SCAN/state/$STATE_FILE"; fi
        else
            "$PY" "$SCAN/laptop/round.py" lead "$(ls -d "$SCAN/reports/$d"/F*/ 2>/dev/null | wc -l)" >/dev/null 2>&1 || true
        fi
    fi
    rm -rf "${SCAN:?}/reports" "${SCAN:?}/.work" "${BB:?}/tmp/scanbatch"
    ( cd "$SCAN" && "$PY" scanner/write_progress.py >> "$LOG" 2>&1 ) || true
    tail -n 5 "$blog" | sed 's/^/    /' >> "$LOG"
    state_after=$(state_sig)
    [ "$state_before" != "$state_after" ]
}

# ---- run-once rounds (Dec 28): once every repo has had its first scan and deep-read, a Start runs
# one round (changed and new repos, plus the weekly light recheck when it's due), sends the owner a
# note that lands on their phone, stops by itself and shuts WSL down to give the RAM back.
ROUNDS="${ROUNDS:-1}"                       # 0 = keep running and resting as before
LIGHT_EVERY_S="${LIGHT_EVERY_S:-604800}"    # weekly light recheck
ROUND_WSL_SHUTDOWN="${ROUND_WSL_SHUTDOWN:-1}"
first_pass_done() { ( cd "$SCAN" && SCAN="$SCAN" BB="$BB" "$PY" laptop/round.py firstpass >/dev/null 2>&1 ); }
light_due() {
    local last; last=$(stat -c %Y "$BB/.light_ran" 2>/dev/null || echo 0)
    [ $(( $(date +%s) - last )) -ge "$LIGHT_EVERY_S" ]
}
finish_round() {
    local out
    if light_due; then
        say "weekly light recheck: names, domains, buckets, docs sites and packages of every repo"
        for p in main fb; do wait_if_frozen; LIGHT=1 scan_batch "$p" || true; done
        touch "$BB/.light_ran"
        import_and_push
    fi
    save_errors
    out=$(SCAN="$SCAN" BB="$BB" GH_TOKEN="${GH_TOKEN:-}" "$PY" "$SCAN/laptop/round.py" finish 2>&1 | tail -n 1)
    ev "round finished, note to your phone: ${out:-no answer}"
    say "round finished: $out; stopping by itself"
    touch "$BB/STOPPED"; rm -f "$BB/WANTED" "$BB/FROZEN" "$BB/.in_round"
    ev "runner stopped by itself after the round"
    rm -f "$ALIVE" "$BB/runner.pid"
    if [ "$ROUND_WSL_SHUTDOWN" = 1 ] && command -v wsl.exe >/dev/null 2>&1; then
        # after this script has ended, so its own files are closed; gives all of WSL's RAM back
        setsid bash -c 'sleep 15; wsl.exe --shutdown' >/dev/null 2>&1 < /dev/null &
    fi
    exit 0
}

import_and_push() {
    local repo
    repo=$(git -C "$PRIV" remote get-url origin | sed -E 's#^https://([^@]*@)?github.com/##; s#\.git$##')
    say "import start"
    local ilog="$BB/tmp/import.log"
    if ( cd "$PRIV" && GITHUB_TOKEN="${GH_TOKEN:-}" GITHUB_REPOSITORY="$repo" TOKEN_POOL="private" \
        AGE_PRIVATE_KEY="$(cat "$BB/age.key")" nice -n 19 "$PY" scanner/import_drops.py "$BB" > "$ilog" 2>&1 ) \
        && ! grep -qE "HTTP (401|403)" "$ilog"; then
        note_ok import "$MSG_IMPORT"
    else
        say "import step failed or GitHub refused it (it tries again next pass)"
        note_fail import "$MSG_IMPORT"
    fi
    cat "$ilog" >> "$LOG"
    ( cd "$PRIV" && GITHUB_TOKEN="${GH_TOKEN:-}" GITHUB_REPOSITORY="$repo" "$PY" scanner/progress_note.py "$SCAN" >> "$LOG" 2>&1 ) || true
    ( cd "$PRIV" && GITHUB_TOKEN="${GH_TOKEN:-}" GITHUB_REPOSITORY="$repo" "$PY" scanner/review_pack.py >> "$LOG" 2>&1 ) || true
    # back up scan progress into the private repo, so a laptop wipe loses nothing
    mkdir -p "$PRIV/state/laptop"
    cp -f "$SCAN"/state/state*.json "$PRIV/state/laptop/" 2>/dev/null || true
    tail -n 300 "$BB/events.log" > "$PRIV/state/laptop/events.txt" 2>/dev/null || true   # why it stopped or paused
    local plog="$BB/tmp/push.log"
    if (
        cd "$PRIV" || exit 0
        git add reports state review 2>/dev/null
        git add learned_rules.toml 2>/dev/null
        if git diff --cached --quiet; then
            # nothing new to save: still check that GitHub accepts the token, or a dead token
            # would only show up on the next lead
            git ls-remote -q origin HEAD >/dev/null 2>&1 && exit 0
            exit 1
        fi
        git -c user.name="laptop-runner" -c user.email="laptop-runner@users.noreply.github.com" \
            commit -q -m "laptop import $(TZ=Asia/Kolkata date +%F)"
        for _ in 1 2 3; do
            git pull -q --rebase --autostash && git push -q && exit 0
            git rebase --abort >/dev/null 2>&1
            sleep 5
        done
        echo "[runner] push failed 3 times; it goes with the next pass"
        exit 1
    ) > "$plog" 2>&1; then
        note_ok push "$MSG_PUSH"; note_ok push-other "$MSG_PUSH_OTHER"
        prune_drops                 # only once the import record is safely on GitHub
    else
        # name the real cause: only a refused login is a token problem
        if grep -qiE "HTTP 40[13]|Authentication failed|could not read Username|Invalid username|Permission to .* denied|returned error: 40[13]" "$plog"; then
            note_ok push-other "$MSG_PUSH_OTHER"; note_fail push "$MSG_PUSH"
        else
            note_ok push "$MSG_PUSH"; note_fail push-other "$MSG_PUSH_OTHER"
        fi
    fi
    cat "$plog" >> "$LOG"
}

# a runner that ended without its exit trap (Windows restart, wsl --shutdown, window closed, crash)
# leaves .alive behind: say so, with the last time it was seen running
if [ -f "$ALIVE" ] && [ -z "${RUNNER_REEXEC:-}" ]; then
    ev "previous run ended without a clean stop; last seen running at $(date -u -d "@$(cat "$ALIVE")" +%FT%TZ 2>/dev/null || echo ?) (Windows restarted or shut down, WSL was shut down, the Ubuntu window was closed, or it crashed)"
fi
date +%s > "$ALIVE"
[ -n "${RUNNER_REEXEC:-}" ] || ev "runner started"
# pressing Start fetches the newest scanner code first (Dec 28: the owner wanted updates without
# waiting up to 6 hours); a restart for new code doesn't fetch again
[ -n "${RUNNER_REEXEC:-}" ] || rm -f "$BB/.last_pull"
if [ -z "${RUNNER_REEXEC:-}" ]; then
    # a round counts from Start; it looks at every repo's latest version (the org crawl) right away
    SCAN="$SCAN" BB="$BB" "$PY" "$SCAN/laptop/round.py" begin >/dev/null 2>&1 || true
    if [ "$ROUNDS" = 1 ] && first_pass_done; then
        echo 1 > "$BB/.in_round"; rm -f "$BB/.orgs-main" "$BB/.orgs-fb"
    else rm -f "$BB/.in_round"; fi
fi
unset RUNNER_REEXEC
say "runner started (pid $$)"
clear_pip_cache_once
while true; do
    rotate_log
    wait_if_frozen
    update_code
    run_pending_tests
    progressed=0
    for p in main fb; do
        wait_if_frozen
        scan_batch "$p" && progressed=1
    done
    wait_if_frozen
    import_and_push
    save_errors
    if [ "$progressed" = 1 ]; then nap "$PASS_SLEEP"
    # a round started after the first pass ends once nothing is left that it can do now (a deep-read
    # waiting on tomorrow's free AI quota carries on next round); a first pass ends when it completes
    elif [ "$ROUNDS" = 1 ] && { [ -f "$BB/.in_round" ] || first_pass_done; }; then finish_round
    else say "nothing new to scan; resting"; nap "$IDLE_SLEEP"; fi
done
