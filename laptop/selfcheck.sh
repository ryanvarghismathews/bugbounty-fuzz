#!/usr/bin/env bash
# Setup self-check (Dec 23): a pass/fail line for everything the scanner needs.
# Runs at the end of setup, from the tray ("Run self-check") or with ~/.bugbounty/laptop/ctl.sh check.
# Exit 0 = everything needed passed (WARN lines are fine). The test push uses a temporary branch
# that is deleted again straight away.
set -u
BB="${BB:-$HOME/.bugbounty}"
GROQ_URL="${GROQ_URL:-https://api.groq.com/openai/v1/models}"
GH_API="${GH_API:-https://api.github.com}"
fails=0
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; fails=$((fails + 1)); }
warn() { printf 'WARN  %s\n' "$*"; }

# keys file
if [ -f "$BB/env" ]; then
    perm=$(stat -c %a "$BB/env")
    [ "$perm" = 600 ] && pass "keys file is private" || fail "keys file can be read by others (chmod 600 $BB/env)"
    # shellcheck disable=SC1091
    . "$BB/env"
else
    fail "no keys file: run the setup again"
fi

# GitHub token: reaches the private repo, can push (temporary branch), can read Issues
priv="$BB/priv"
if [ -z "${GH_TOKEN:-}" ]; then
    fail "no GitHub token saved"
elif ! git -C "$priv" ls-remote -q origin HEAD >/dev/null 2>&1; then
    fail "GitHub token can't read your private repo (expired, or the repo isn't selected on the token)"
else
    pass "GitHub token can read your private repo"
    br="laptop-selfcheck-$$"
    if git -C "$priv" push -q origin "HEAD:refs/heads/$br" >/dev/null 2>&1; then
        git -C "$priv" push -q origin --delete "$br" >/dev/null 2>&1 \
            && pass "test push worked (temporary branch made and deleted)" \
            || warn "test push worked, but deleting the temporary branch $br failed: delete it on GitHub"
    else
        fail "GitHub token can't push: give it Contents read and write on the private repo"
    fi
    repo=$(git -C "$priv" remote get-url origin | sed -E 's#^https://([^@]*@)?github.com/##; s#\.git$##')
    code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $GH_TOKEN" \
        -H "Accept: application/vnd.github+json" "$GH_API/repos/$repo/issues?per_page=1")
    [ "$code" = 200 ] && pass "GitHub token can read Issues" \
        || fail "GitHub token can't use Issues (HTTP $code): give it Issues read and write"
fi

# Groq keys: each saved key must be accepted
nkeys=0
for v in GROQ_API_KEY GROQ_API_KEY2 GROQ_API_KEY3 GROQ_API_KEY4; do
    k="${!v:-}"
    [ -n "$k" ] || continue
    nkeys=$((nkeys + 1))
    n="${v#GROQ_API_KEY}"; n="${n:-1}"
    code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $k" "$GROQ_URL")
    case "$code" in
        200) pass "Groq key $n works" ;;
        429) pass "Groq key $n works (busy right now)" ;;
        401|403) fail "Groq key $n is refused: copy it again from console.groq.com" ;;
        *) warn "Groq key $n: couldn't check (HTTP $code)" ;;
    esac
done
[ "$nkeys" -gt 0 ] || fail "no Groq keys saved: leads can't be judged"

# tools
export PATH="$BB/bin:$BB/codeql:$PATH"
for t in git python3 age gitleaks osv-scanner semgrep zizmor trufflehog codeql; do
    if command -v "$t" >/dev/null 2>&1; then pass "$t installed"
    else
        case "$t" in
            git|python3|age|gitleaks|osv-scanner) fail "$t missing: run the setup again" ;;
            *) warn "$t missing: those checks are skipped until you run the setup again" ;;
        esac
    fi
done

# laptop limits
memk=$(awk '/MemTotal/ {print $2}' /proc/meminfo)
if [ "$memk" -le 2300000 ]; then pass "WSL memory limit active ($((memk / 1024)) MB)"
else warn "WSL can use $((memk / 1024)) MB, not 2 GB: run 'wsl --shutdown' in PowerShell, then restart"
fi
freek=$(df -Pk "$BB" | awk 'NR==2 {print $4}')
if [ "$freek" -ge $((8 * 1024 * 1024)) ]; then pass "disk space ok ($((freek / 1024 / 1024)) GB free)"
else fail "only $((freek / 1024 / 1024)) GB free: the scanner needs about 8 GB"
fi
[ -f "$BB/age.key" ] && [ -s "$BB/age.pub" ] && pass "local encryption key present" || fail "encryption key missing: run the setup again"

echo
if [ "$fails" -eq 0 ]; then echo "All needed checks passed."; else echo "$fails check(s) failed. Fix the FAIL lines, then run the check again."; fi
[ "$fails" -eq 0 ]
