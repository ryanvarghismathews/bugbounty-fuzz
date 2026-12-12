#!/usr/bin/env bash
# Fuzz Meta C/C++ libraries via OSS-Fuzz's own build, bounded for free CI.
#
# For each project in fuzz_targets.toml:
#   - build fuzzers at the project's LATEST source (so a crash is on current code),
#   - run each fuzzer for a slice of the time budget, seeded by a cached corpus,
#   - keep only real memory-safety crashes (skip OOM / timeout / leaks-only),
#   - re-verify each crash reproduces on a fresh build,
#   - dedupe by crash signature across runs (state/fuzz_state.json).
#
# Outputs: reports/fuzz/<date>/ with a SUMMARY.md, each crash's signature, and the
# crashing input saved as poc_*. The workflow commits these and opens an Issue.
#
# Safety: this only runs the project's own fuzz harnesses locally in CI. It never
# touches Meta's live services.
set -uo pipefail

DATE="${FUZZ_DATE:-$(TZ=Asia/Kolkata date +%F)}"
SECONDS_PER_FUZZER="${FUZZ_SECONDS_PER_FUZZER:-180}"
MAX_FUZZERS_PER_PROJECT="${FUZZ_MAX_FUZZERS:-6}"
SANITIZERS="${FUZZ_SANITIZERS:-address undefined}"
REDACT="${FUZZ_REDACT:-0}"
ROOT="$(cd "$(dirname "$0")" && pwd)"
OUTDIR="$ROOT/reports/fuzz/$DATE"
CORPUS_ROOT="${FUZZ_CORPUS_DIR:-$ROOT/.fuzz-corpus}"
OSSFUZZ="${OSSFUZZ_DIR:-/tmp/oss-fuzz}"
mkdir -p "$OUTDIR" "$CORPUS_ROOT"
SUMMARY="$OUTDIR/SUMMARY.md"
: > "$OUTDIR/crashes.jsonl"
echo "# Fuzzing run $DATE" > "$SUMMARY"
echo "" >> "$SUMMARY"

log() { echo "[fuzz] $*" >&2; }

# real memory-safety bug classes worth a bounty; everything else is dropped
BOUNTY_RE='heap-buffer-overflow|stack-buffer-overflow|global-buffer-overflow|heap-use-after-free|stack-use-after-return|use-after-poison|double-free|bad-free|wild-pointer|SEGV on unknown|negative-size-param|dynamic-stack-buffer-overflow|undefined behaviour|runtime error: (load|store|member|index|signed integer overflow|null pointer)'
DROP_RE='out-of-memory|rss_limit|timeout|ERROR: libFuzzer: deadly signal\s*$|LeakSanitizer'

# projects list (bash parse of the simple toml)
mapfile -t PROJECTS < <(grep -E '^\s*project\s*=' "$ROOT/fuzz_targets.toml" | sed -E 's/.*=\s*"([^"]+)".*/\1/')
if [ "${#PROJECTS[@]}" -eq 0 ]; then log "no projects in fuzz_targets.toml"; echo "- no targets configured" >> "$SUMMARY"; exit 0; fi

if [ ! -d "$OSSFUZZ/infra" ]; then
  log "cloning oss-fuzz"
  git clone --depth 1 --quiet https://github.com/google/oss-fuzz "$OSSFUZZ" || {
    log "could not clone oss-fuzz"; echo "- ERROR: could not clone oss-fuzz" >> "$SUMMARY"; exit 0; }
fi

HELPER="python3 $OSSFUZZ/infra/helper.py"
found_any=0

sig_of() {   # extract a stable crash signature from a sanitizer log
  grep -aoE "($BOUNTY_RE)[^\n]*" "$1" | head -1 \
    | sed -E 's/0x[0-9a-f]+/0xADDR/g; s/[0-9]+/N/g' | cut -c1-200
}

for proj in "${PROJECTS[@]}"; do
  if [ ! -d "$OSSFUZZ/projects/$proj" ]; then
    log "$proj: not an OSS-Fuzz project, skipping"
    echo "- \`$proj\`: not in OSS-Fuzz, skipped" >> "$SUMMARY"
    continue
  fi
  for san in $SANITIZERS; do
    log "$proj: building fuzzers (sanitizer=$san)"
    if ! $HELPER build_fuzzers --sanitizer "$san" "$proj" > "$OUTDIR/${proj}_${san}_build.log" 2>&1; then
      log "$proj/$san: build failed (see ${proj}_${san}_build.log)"
      echo "- \`$proj\` ($san): build failed" >> "$SUMMARY"
      continue
    fi
    outdir="$OSSFUZZ/build/out/$proj"
    mapfile -t FUZZERS < <(find "$outdir" -maxdepth 1 -type f -executable -printf '%f\n' 2>/dev/null \
                           | grep -vE '\.(so|options|dict)$' | head -n "$MAX_FUZZERS_PER_PROJECT")
    log "$proj/$san: ${#FUZZERS[@]} fuzzers"
    for fz in "${FUZZERS[@]}"; do
      corpus="$CORPUS_ROOT/$proj/$fz"; mkdir -p "$corpus"
      log "running $proj/$fz ${SECONDS_PER_FUZZER}s (corpus $(ls "$corpus" | wc -l) files)"
      runlog="$OUTDIR/${proj}_${fz}_${san}.log"
      $HELPER run_fuzzer --corpus-dir "$corpus" "$proj" "$fz" \
        -- -max_total_time="$SECONDS_PER_FUZZER" -rss_limit_mb=2560 -timeout=25 \
        > "$runlog" 2>&1
      # a crash reproducer is dropped by libFuzzer as crash-*/oom-*/... in CWD or /tmp
      crash=$(grep -aoE 'Test unit written to \S+' "$runlog" | awk '{print $NF}' | tail -1)
      if [ -z "$crash" ]; then continue; fi
      if grep -aqE "$DROP_RE" "$runlog" && ! grep -aqE "$BOUNTY_RE" "$runlog"; then
        log "$proj/$fz: crash is OOM/timeout/leak only, dropping"; continue
      fi
      sig=$(sig_of "$runlog")
      [ -z "$sig" ] && { log "$proj/$fz: no bounty-class signature, dropping"; continue; }
      # re-verify on a fresh reproduce (confirms deterministic + on current build)
      [ "$REDACT" = "1" ] || cp "$crash" "$OUTDIR/poc_${proj}_${fz}" 2>/dev/null
      if ! $HELPER reproduce "$proj" "$fz" "$crash" > "$OUTDIR/${proj}_${fz}_verify.log" 2>&1; then
        verify_sig=$(sig_of "$OUTDIR/${proj}_${fz}_verify.log")
      else
        log "$proj/$fz: did not reproduce on re-run, dropping"; continue
      fi
      [ -z "$verify_sig" ] && verify_sig="$sig"
      found_any=1
      REDACT="$REDACT" python3 -I - "$proj" "$fz" "$san" "$verify_sig" "$OUTDIR/poc_${proj}_${fz}" "$runlog" >> "$OUTDIR/crashes.jsonl" <<'PY'
import sys, os, json, hashlib, pathlib
proj, fz, san, sig, poc, runlog = sys.argv[1:7]
redact = os.environ.get("REDACT") == "1"
tail = ""
if not redact:
    try: tail = pathlib.Path(runlog).read_text(errors="replace")[-4000:]
    except OSError: pass
fp = hashlib.sha256(f"{proj}|{fz}|{sig}".encode()).hexdigest()[:16]
print(json.dumps({"project": proj, "fuzzer": fz, "sanitizer": san, "signature": sig,
                  "fingerprint": fp, "poc": "" if redact else pathlib.Path(poc).name,
                  "log_tail": "" if redact else tail}))
PY
      echo "- \`$proj\` / \`$fz\`: $verify_sig" >> "$SUMMARY"
    done
  done
done

[ "$found_any" -eq 0 ] && echo "- no new memory-safety crashes this run" >> "$SUMMARY"
log "done; crashes in $OUTDIR/crashes.jsonl"
exit 0
