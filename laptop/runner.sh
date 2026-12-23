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
SCAN="$BB/scan"
PRIV="$BB/priv"
LOG="$BB/runner.log"
PASS_SLEEP="${PASS_SLEEP:-120}"       # pause between passes
IDLE_SLEEP="${IDLE_SLEEP:-1800}"      # pause when a pass found nothing new to scan
BATCH_SECONDS="${BATCH_SECONDS:-2400}"
PY="${PY:-$BB/venv/bin/python3}"
[ -x "$PY" ] || PY=python3

# shellcheck disable=SC1091
[ -f "$BB/env" ] && . "$BB/env"
export PATH="$BB/bin:$BB/codeql:$PATH"
# laptop limits (see the owner's guide): one repo on disk at a time, small CodeQL budget
export MAX_REPO_MB="${MAX_REPO_MB:-1000}" MIN_FREE_GB_CLONE="${MIN_FREE_GB_CLONE:-3}"
export MIN_FREE_GB_FULLCLONE="${MIN_FREE_GB_FULLCLONE:-5}" CODEQL_ENABLED="${CODEQL_ENABLED:-1}"
export CODEQL_RAM_MB="${CODEQL_RAM_MB:-1200}" CODEQL_MAX_SOURCE_MB="${CODEQL_MAX_SOURCE_MB:-40}"

echo $$ > "$BB/runner.pid"
trap 'echo "[runner] $(date -u +%FT%TZ) stopping" >> "$LOG"; rm -f "$BB/runner.pid"; exit 0' TERM INT

say() { echo "[runner] $(date -u +%FT%TZ) $*" >> "$LOG"; }

rotate_log() {
    if [ -f "$LOG" ] && [ "$(stat -c %s "$LOG" 2>/dev/null || echo 0)" -gt 20000000 ]; then
        mv -f "$LOG" "$LOG.1"
    fi
}

wait_if_frozen() {
    # a freeze made while nothing ran (or kept over a restart) is a flag file
    while [ -f "$BB/FROZEN" ]; do sleep 20; done
}

update_code() {
    # pull new scanner code at most every 6 hours; local progress files stay (autostash)
    local stamp="$BB/.last_pull" now
    now=$(date +%s)
    if [ ! -f "$stamp" ] || [ $((now - $(cat "$stamp"))) -gt 21600 ]; then
        git -C "$SCAN" pull -q --rebase --autostash >> "$LOG" 2>&1 || { git -C "$SCAN" rebase --abort >/dev/null 2>&1; say "scan repo pull failed; using current code"; }
        git -C "$PRIV" pull -q --rebase --autostash >> "$LOG" 2>&1 || { git -C "$PRIV" rebase --abort >/dev/null 2>&1; say "private repo pull failed; using current copy"; }
        echo "$now" > "$stamp"
    fi
}

scan_batch() {   # $1 = pipeline name: main | fb
    local p="$1" d extra bt blog state_before state_after
    if [ "$p" = "fb" ]; then
        export ORGS="facebookresearch" STATE_FILE="state_fb.json" TOKEN_POOL="code-scan-fb" PROGRESS_FILE="backlog_progress-fb.txt"
    else
        export ORGS="facebookincubator,meta-llama,facebook,meta" STATE_FILE="state.json" TOKEN_POOL="code-scan" PROGRESS_FILE="backlog_progress.txt"
    fi
    d=$(date -u +%F)
    # the org crawl (repo list refresh) once a day per pipeline; other batches are backlog-only
    if [ "$(cat "$BB/.orgs-$p" 2>/dev/null)" = "$d" ]; then extra="--skip-orgs"; else extra=""; fi
    bt="$BB/tmp/scanbatch"
    blog="$BB/tmp/batch-$p.log"
    rm -rf "${BB:?}/tmp/scanbatch" "${SCAN:?}/.work" "${SCAN:?}/reports"
    mkdir -p "$bt"
    state_before=$(md5sum "$SCAN/state/$STATE_FILE" 2>/dev/null | cut -c1-32)
    say "scan $p start${extra:+ (backlog only)}"
    ( cd "$SCAN" && env -u GITHUB_TOKEN GITHUB_STEP_SUMMARY=/dev/null TMPDIR="$bt" \
        nice -n 19 ionice -c3 timeout --kill-after=60 "$BATCH_SECONDS" \
        "$PY" scan.py --backlog --no-issues --skip-variants $extra --date "$d" > "$blog" 2>&1 )
    [ -z "$extra" ] && echo "$d" > "$BB/.orgs-$p"
    if ls "$SCAN/reports/$d"/F*/ >/dev/null 2>&1; then
        if ! ( cd "$SCAN" && "$PY" scanner/encrypt_out.py "reports/$d" "$BB/age.pub" "$BB/drops" "$blog" >> "$LOG" 2>&1 ); then
            say "encrypt failed; putting $p progress back so these findings are found again"
            git -C "$SCAN" checkout -- "state/$STATE_FILE" 2>/dev/null || true
        fi
    fi
    rm -rf "${SCAN:?}/reports" "${SCAN:?}/.work" "${BB:?}/tmp/scanbatch"
    ( cd "$SCAN" && "$PY" scanner/write_progress.py >> "$LOG" 2>&1 ) || true
    tail -n 5 "$blog" | sed 's/^/    /' >> "$LOG"
    state_after=$(md5sum "$SCAN/state/$STATE_FILE" 2>/dev/null | cut -c1-32)
    [ "$state_before" != "$state_after" ]
}

import_and_push() {
    local repo
    repo=$(git -C "$PRIV" remote get-url origin | sed -E 's#^https://([^@]*@)?github.com/##; s#\.git$##')
    say "import start"
    ( cd "$PRIV" && GITHUB_TOKEN="${GH_TOKEN:-}" GITHUB_REPOSITORY="$repo" TOKEN_POOL="private" \
        AGE_PRIVATE_KEY="$(cat "$BB/age.key")" nice -n 19 "$PY" scanner/import_drops.py "$BB" >> "$LOG" 2>&1 ) || say "import step failed (it tries again next pass)"
    ( cd "$PRIV" && GITHUB_TOKEN="${GH_TOKEN:-}" GITHUB_REPOSITORY="$repo" "$PY" scanner/progress_note.py "$SCAN" >> "$LOG" 2>&1 ) || true
    ( cd "$PRIV" && GITHUB_TOKEN="${GH_TOKEN:-}" GITHUB_REPOSITORY="$repo" "$PY" scanner/review_pack.py >> "$LOG" 2>&1 ) || true
    # back up scan progress into the private repo, so a laptop wipe loses nothing
    mkdir -p "$PRIV/state/laptop"
    cp -f "$SCAN"/state/state*.json "$PRIV/state/laptop/" 2>/dev/null || true
    (
        cd "$PRIV" || exit 0
        git add reports state review 2>/dev/null
        git add learned_rules.toml 2>/dev/null
        git diff --cached --quiet && exit 0
        git -c user.name="laptop-runner" -c user.email="laptop-runner@users.noreply.github.com" \
            commit -q -m "laptop import $(TZ=Asia/Kolkata date +%F)"
        for _ in 1 2 3; do
            git pull -q --rebase --autostash && git push -q && exit 0
            git rebase --abort >/dev/null 2>&1
            sleep 5
        done
        echo "[runner] push failed 3 times; it goes with the next pass"
    ) >> "$LOG" 2>&1
}

say "runner started (pid $$)"
while true; do
    rotate_log
    wait_if_frozen
    update_code
    progressed=0
    for p in main fb; do
        wait_if_frozen
        scan_batch "$p" && progressed=1
    done
    wait_if_frozen
    import_and_push
    if [ "$progressed" = 1 ]; then sleep "$PASS_SLEEP"; else say "nothing new to scan; resting"; sleep "$IDLE_SLEEP"; fi
done
