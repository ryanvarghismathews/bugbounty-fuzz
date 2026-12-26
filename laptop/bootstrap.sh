#!/usr/bin/env bash
# One-time laptop setup (Dec 23). Run inside Ubuntu on WSL:
#   bash <(curl -fsSL https://raw.githubusercontent.com/ryanvarghismathews/bugbounty-fuzz/main/laptop/bootstrap.sh)
# It asks for your GitHub token and Groq keys (typing is hidden), installs the free scanning tools
# into ~/.bugbounty, caps WSL at 2 GB RAM / 2 CPU cores, and adds the tray icon to Windows startup.
# Run it again any time to update tools or change keys; your scan progress is kept.
set -euo pipefail
BB="$HOME/.bugbounty"
OWNER="${OWNER:-ryanvarghismathews}"
SKIP_APT="${SKIP_APT:-0}" SKIP_TOOLS="${SKIP_TOOLS:-0}" SKIP_WINDOWS="${SKIP_WINDOWS:-0}"
GITLEAKS_VERSION="8.21.2"
TRUFFLEHOG_VERSION="3.92.0"   # backup download when trufflehog's own installer fails
AGE_VERSION="1.2.1"

say() { printf '\n== %s\n' "$*"; }
mkdir -p "$BB/bin" "$BB/tmp" "$BB/drops"
chmod 700 "$BB"

# ---------------------------------------------------------------- keys
if [ ! -f "$BB/env" ] || [ "${ASK_KEYS:-0}" = 1 ]; then
    say "Keys (what you type is hidden; press Enter to leave a Groq key empty)"
    read -rsp "GitHub token (fine-grained, your two bugbounty repos): " GH; echo
    [ -n "$GH" ] || { echo "A GitHub token is needed."; exit 1; }
    keys=()
    for n in "" 2 3 4; do
        read -rsp "Groq API key ${n:-1}: " k; echo
        keys+=("$k")
    done
    umask 077
    {
        printf 'export GH_TOKEN=%q\nexport SCAN_PAT=%q\n' "$GH" "$GH"
        printf 'export GROQ_API_KEY=%q\nexport GROQ_API_KEY2=%q\nexport GROQ_API_KEY3=%q\nexport GROQ_API_KEY4=%q\n' \
            "${keys[0]}" "${keys[1]}" "${keys[2]}" "${keys[3]}"
    } > "$BB/env"
    chmod 600 "$BB/env"
    umask 022
fi
# shellcheck disable=SC1091
. "$BB/env"

# ---------------------------------------------------------------- system packages
if [ "$SKIP_APT" != 1 ]; then
    say "Installing system packages (asks for your Ubuntu password)"
    sudo apt-get update -qq
    sudo apt-get install -y -qq python3 python3-venv python3-pip git curl jq unzip ca-certificates >/dev/null
fi

# ---------------------------------------------------------------- repos
say "Getting the scanner code"
clone_or_pull() {  # $1 = repo name, $2 = folder
    if [ -d "$2/.git" ]; then git -C "$2" pull -q --rebase --autostash || true
    else git clone -q "https://x-access-token:${GH_TOKEN}@github.com/$OWNER/$1.git" "$2"
    fi
    # keep the token out of .git/config: git asks the helper below instead
    git -C "$2" remote set-url origin "https://github.com/$OWNER/$1.git"
    git -C "$2" config user.name laptop-runner            # rebases and pulls need a name (Dec 26)
    git -C "$2" config user.email laptop-runner@users.noreply.github.com
    git -C "$2" config credential.helper "!f() { . \"$BB/env\"; echo username=x-access-token; echo password=\$GH_TOKEN; }; f"
}
clone_or_pull bugbounty-fuzz "$BB/scan"
clone_or_pull bugbounty "$BB/priv"
# restore scan progress from the private repo's backup on a fresh laptop
if [ -d "$BB/priv/state/laptop" ] && [ ! -f "$BB/.restored" ]; then
    cp -f "$BB/priv/state/laptop/"state*.json "$BB/scan/state/" 2>/dev/null || true
    touch "$BB/.restored"
fi
ln -sfn "$BB/scan/laptop" "$BB/laptop"

# ---------------------------------------------------------------- tools
if [ "$SKIP_TOOLS" != 1 ]; then
    say "Installing scanning tools (a few minutes; CodeQL is the big one)"
    [ -x "$BB/venv/bin/python3" ] || python3 -m venv "$BB/venv"
    "$BB/venv/bin/pip" install -q --no-cache-dir --upgrade pip
    "$BB/venv/bin/pip" install -q --no-cache-dir pyyaml semgrep zizmor pillow
    ln -sfn "$BB/venv/bin/semgrep" "$BB/bin/semgrep"
    ln -sfn "$BB/venv/bin/zizmor" "$BB/bin/zizmor"
    cd "$BB/tmp"
    curl -sSfL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" | tar -xz gitleaks
    mv -f gitleaks "$BB/bin/"
    curl -sSfL "https://github.com/FiloSottile/age/releases/download/v${AGE_VERSION}/age-v${AGE_VERSION}-linux-amd64.tar.gz" | tar -xz
    mv -f age/age age/age-keygen "$BB/bin/"; rm -rf "${BB:?}/tmp/age"
    # a tool that fails to download is skipped (the scanner runs without it); run setup again later
    if ! curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh \
            | sh -s -- -b "$BB/bin" >/dev/null 2>&1 || [ ! -x "$BB/bin/trufflehog" ]; then
        # backup: a pinned release straight from GitHub (the installer needs GitHub's API, which can refuse)
        curl -sSfL "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_amd64.tar.gz" \
            | tar -xz -C "$BB/bin" trufflehog 2>/dev/null \
            && echo "trufflehog installed from the backup download" \
            || echo "trufflehog download failed; skipped for now (run setup again later)"
    fi
    curl -sSfL -o "$BB/bin/osv-scanner" https://github.com/google/osv-scanner/releases/latest/download/osv-scanner_linux_amd64 \
        && chmod +x "$BB/bin/osv-scanner" || { rm -f "$BB/bin/osv-scanner"; echo "osv-scanner download failed; skipped for now"; }
    if [ ! -x "$BB/codeql/codeql" ] || [ "${UPDATE_CODEQL:-0}" = 1 ]; then
        curl -sSfL -o "$BB/tmp/cql.tar.gz" https://github.com/github/codeql-action/releases/latest/download/codeql-bundle-linux64.tar.gz
        rm -rf "${BB:?}/codeql"
        tar -xzf "$BB/tmp/cql.tar.gz" -C "$BB"
        rm -f "$BB/tmp/cql.tar.gz"
    fi
fi

# ---------------------------------------------------------------- drop key (local only)
if [ ! -f "$BB/age.key" ]; then
    say "Making the local encryption key"
    (umask 077; "$BB/bin/age-keygen" -o "$BB/age.key" 2>/dev/null || age-keygen -o "$BB/age.key")
    grep -o 'age1[0-9a-z]*' "$BB/age.key" | head -1 > "$BB/age.pub"
fi

# ---------------------------------------------------------------- Windows side
if [ "$SKIP_WINDOWS" != 1 ] && command -v cmd.exe >/dev/null 2>&1; then
    say "Setting up the tray icon and the 2 GB limit"
    winvar() { cmd.exe /c "echo %$1%" 2>/dev/null | tr -d '\r'; }
    WPROFILE=$(wslpath "$(winvar USERPROFILE)")
    WAPPDATA=$(wslpath "$(winvar APPDATA)")
    APPDIR="$WAPPDATA/BugBountyScanner"
    STARTUP="$WAPPDATA/Microsoft/Windows/Start Menu/Programs/Startup"
    mkdir -p "$APPDIR"
    cp -f "$BB/laptop/tray.ps1" "$APPDIR/tray.ps1"
    WAPPDIR=$(wslpath -w "$APPDIR")
    DISTRO="${WSL_DISTRO_NAME:-Ubuntu}"
    printf 'Set sh = CreateObject("WScript.Shell")\r\nsh.Run "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""%s\\tray.ps1"" -Distro %s", 0, False\r\n' \
        "$WAPPDIR" "$DISTRO" > "$STARTUP/BugBountyScanner.vbs"
    # cap the whole WSL VM: 2 GB RAM, 2 CPU cores (keeps any other [wsl2] lines you had)
    WC="$WPROFILE/.wslconfig"
    if [ -f "$WC" ] && ! grep -q 'BugBountyScanner' "$WC"; then cp -f "$WC" "$WC.before-scanner"; fi
    python3 - "$WC" <<'PY'
import re, sys
from pathlib import Path
p = Path(sys.argv[1])
text = p.read_text(encoding="utf-8", errors="replace") if p.exists() else ""
want = {"memory": "2GB", "processors": "2"}
lines = text.splitlines()
if not any(l.strip().lower() == "[wsl2]" for l in lines):
    lines = ["[wsl2]"] + lines
out, in_wsl2 = [], False
for l in lines:
    s = l.strip().lower()
    if s.startswith("["):
        in_wsl2 = s == "[wsl2]"
        out.append(l)
        if in_wsl2:
            out.append("# BugBountyScanner: limits for the scanner")
            out += [f"{k}={v}" for k, v in want.items()]
        continue
    if in_wsl2 and (re.match(r"\s*(memory|processors)\s*=", l, re.I) or "BugBountyScanner" in l):
        continue
    out.append(l)
p.write_text("\r\n".join(out) + "\r\n", encoding="utf-8")
PY
    echo "Tray icon added to Windows startup. WSL limited to 2 GB RAM and 2 CPU cores."
fi

say "Self-check"
if [ "${SKIP_SELFCHECK:-0}" != 1 ]; then "$BB/laptop/selfcheck.sh" || true; fi

say "Done"
echo "Next: in Windows PowerShell run   wsl --shutdown   (applies the 2 GB limit), then restart Windows."
echo "The icon by the clock: green = running, blue = frozen, grey = stopped, red = needs you."
echo "Run the self-check again any time from the icon's menu."
