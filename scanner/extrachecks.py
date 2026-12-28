#!/usr/bin/env python3
"""Checks for bug kinds the owner found by hand and the scanner had no rule for (Dec 28):

1. Firmware settings (ESP-IDF sdkconfig files): both hardware watchdogs off, or secure boot /
   flash encryption / JTAG / ROM download left in an insecure mode.        -> fw.* (watch list)
2. Private-key bytes written into C/C++ source: a 32/48/64/66-byte array named like a private key,
   in a file that signs or derives keys, that is not a published test vector. -> secret.embedded-key
3. PHP: an endpoint that copies the caller's Origin into Access-Control-Allow-Origin together with
   Access-Control-Allow-Credentials: true and no allow-list.                -> php.cors-reflection
   PHP / WordPress request handlers that anyone can call (no nonce or capability check) and that
   read the request body.                                                    -> php.unauth-endpoint
4. Mobile app settings: a debuggable or plain-HTTP Android app, an exported content provider with
   no permission, iOS App Transport Security off.                            -> mobile.* (watch list)

Text checks only (no network, no extra tools): each file is read once, line by line.
"""
from __future__ import annotations

import re
from pathlib import Path

from .common import Finding, is_test_like, read_lines, snippet_around

MAX_BYTES = 400_000


# ------------------------------------------------------------------ 1. firmware settings
_SDKCONFIG = re.compile(r"(^|/)sdkconfig(\.defaults)?([.\w-]*)$")
_SDK_SKIP = re.compile(r"(^|[./_-])(ci|test|tests|unity|example|qemu|coverage)([./_-]|$)", re.I)
_OFF = lambda key: re.compile(rf"^\s*(?:{key}\s*=\s*n\s*$|#\s*{key} is not set\s*$)")  # noqa: E731
_ON = lambda key: re.compile(rf"^\s*{key}\s*=\s*y\s*$")  # noqa: E731
INT_WDT = _OFF("CONFIG_ESP_INT_WDT")
TASK_WDT = _OFF("CONFIG_ESP_TASK_WDT(?:_EN)?")
INSECURE = [
    (_ON("CONFIG_SECURE_BOOT_INSECURE"), "secure boot runs in insecure mode (CONFIG_SECURE_BOOT_INSECURE)"),
    (_ON("CONFIG_SECURE_FLASH_ENCRYPTION_MODE_DEVELOPMENT"),
     "flash encryption is in development mode, so it can be turned off (CONFIG_SECURE_FLASH_ENCRYPTION_MODE_DEVELOPMENT)"),
    (_ON("CONFIG_SECURE_BOOT_ALLOW_JTAG"), "JTAG stays enabled with secure boot (CONFIG_SECURE_BOOT_ALLOW_JTAG)"),
    (_ON("CONFIG_SECURE_BOOT_ALLOW_ROM_BASIC"), "the ROM BASIC console stays reachable (CONFIG_SECURE_BOOT_ALLOW_ROM_BASIC)"),
    (_ON("CONFIG_SECURE_FLASH_UART_BOOTLOADER_ALLOW_ENC"),
     "the UART bootloader can still write encrypted flash (CONFIG_SECURE_FLASH_UART_BOOTLOADER_ALLOW_ENC)"),
    (_ON("CONFIG_SECURE_BOOT_ALLOW_SHORT_APP_PARTITION"), "a short app partition passes secure boot (CONFIG_SECURE_BOOT_ALLOW_SHORT_APP_PARTITION)"),
]


def firmware_config(repo: str, rel: str, lines: list[str], commit: str) -> list[Finding]:
    if not _SDKCONFIG.search(rel) or _SDK_SKIP.search(Path(rel).name) or is_test_like(rel):
        return []
    out: list[Finding] = []
    dev = bool(re.search(r"(^|[._-])(dev|debug)([._-]|$)", Path(rel).name, re.I))
    i_off = next((i for i, l in enumerate(lines, 1) if INT_WDT.match(l)), 0)
    t_off = next((i for i, l in enumerate(lines, 1) if TASK_WDT.match(l)), 0)
    if i_off and t_off:
        ln = min(i_off, t_off)
        out.append(Finding(
            repo=repo, rule="fw.watchdog-disabled", bug_class="Firmware hardware watchdogs disabled",
            path=rel, line=ln, commit=commit, severity="medium", source="builtin",
            message=(f"`{rel}` turns off both the interrupt watchdog and the task watchdog. A device that "
                     f"hangs (a bug, or input that makes a loop spin) never resets itself."),
            snippet=snippet_around(lines, ln, 4, 4),
            evidence={"settings": [lines[i_off - 1].strip(), lines[t_off - 1].strip()], "dev_config": dev,
                      "chain_parts": 1}))
    for rx, why in INSECURE:
        ln = next((i for i, l in enumerate(lines, 1) if rx.match(l)), 0)
        if ln:
            out.append(Finding(
                repo=repo, rule="fw.insecure-boot-config", bug_class="Insecure firmware security setting",
                path=rel, line=ln, commit=commit, severity="medium", source="builtin",
                message=f"`{rel}`: {why}. Someone with the device can read or replace its firmware.",
                snippet=snippet_around(lines, ln, 3, 3),
                evidence={"setting": lines[ln - 1].strip(), "dev_config": dev, "chain_parts": 1}))
    return out


# ------------------------------------------------------------------ 2. key bytes in C/C++
_C_EXT = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".ino", ".m", ".mm"}
_ARR = re.compile(r"\b(?:static\s+)?(?:const\s+)?(?:uint8_t|u8|unsigned\s+char|char|BYTE|byte)\s+"
                  r"([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*[A-Za-z0-9_ +*]*\]\s*=\s*\{")
_KEYNAME = re.compile(r"(priv|private|secret|scalar|seed|signing|sign_key|sk$|^sk_|_sk_)", re.I)
_NOT_KEY = re.compile(r"(pub|public|nonce|(^|_)iv(_|$)|(^|_)tag(_|$)|test|vector|example|dummy|sample|zero|mask|"
                      r"salt|label|info|context|expected|kat|fixture)", re.I)
_CRYPTO_USE = re.compile(r"(sign|ecdsa|ecdh|uECC|mbedtls_|psa_|x25519|ed25519|curve25519|secp256|"
                         r"hmac|crypto_|wc_|EVP_|noise)", re.I)
_BYTE = re.compile(r"0[xX][0-9a-fA-F]{1,2}\b|\b\d{1,3}\b|'(?:\\.|[^'\\])'")
# first 8 bytes (hex) of private keys published as test vectors (RFC 7748, RFC 8032, common KATs)
KNOWN_TEST_KEYS = {"77076d0a7318a57d", "5dab087e624a8a4b", "9d61b19deffd5a60", "4ccd089b28ff96da",
                   "c5aa8df43f9f837b", "a546e36bf0527c9d", "4b66e9d4d1b4673c", "0000000000000000"}


def _bytes_of(body: str) -> list[int]:
    out = []
    for m in _BYTE.finditer(body):
        t = m.group(0)
        if t.startswith("'"):
            out.append(ord(t[1:-1][-1]) & 0xFF)
        else:
            try:
                v = int(t, 16) if t.lower().startswith("0x") else int(t)
            except ValueError:
                continue
            if v > 255:
                return []
            out.append(v)
    return out


def c_key_arrays(repo: str, rel: str, lines: list[str], commit: str) -> list[Finding]:
    if Path(rel).suffix.lower() not in _C_EXT or is_test_like(rel) or \
            re.search(r"(^|/)(third[-_]?party|vendor|external|deps|test[-_]?vectors?|kat)/", rel, re.I):
        return []
    text = "\n".join(lines)
    if not _CRYPTO_USE.search(text):
        return []
    out: list[Finding] = []
    for i, ln in enumerate(lines, 1):
        m = _ARR.search(ln)
        if not m:
            continue
        name = m.group(1)
        if not _KEYNAME.search(name) or _NOT_KEY.search(name):
            continue
        body_lines = [ln[m.end():]]
        j = i
        while "}" not in body_lines[-1] and j < len(lines) and j - i < 20:
            body_lines.append(lines[j])
            j += 1
        body = " ".join(body_lines).split("}", 1)[0]
        b = _bytes_of(body)
        if len(b) not in (32, 48, 64, 66) or len(set(b)) < 8:
            continue
        if all(b[k] == (b[0] + k) % 256 for k in range(len(b))):
            continue                         # 0, 1, 2, ... filler
        head = "".join(f"{x:02x}" for x in b[:8])
        if head in KNOWN_TEST_KEYS:
            continue
        out.append(Finding(
            repo=repo, rule="secret.embedded-key", bug_class="Private key bytes hardcoded in source",
            path=rel, line=i, commit=commit, severity="high", source="builtin",
            message=(f"`{name}` in `{rel}` holds {len(b)} bytes named like a private key, in code that signs "
                     f"or derives keys. Anyone with the source has the key; if devices share it, one copy "
                     f"lets someone pose as all of them."),
            snippet=f"{lines[i - 1][:m.end()].strip()} {head[:4]}... ({len(b)} bytes, not copied)",
            evidence={"array": name, "bytes": len(b), "placeholder": False, "label": "Private key bytes",
                      "chain_parts": 2}))
    return out


# ------------------------------------------------------------------ 3. PHP
_ACAO = re.compile(r"""header\s*\(\s*(['"])Access-Control-Allow-Origin\s*:\s*(.*)$""", re.I)
_ACAC = re.compile(r"Access-Control-Allow-Credentials\s*:\s*true", re.I)
_ORIGIN_SRC = re.compile(r"\$_SERVER\s*\[\s*['\"]HTTP_ORIGIN['\"]\s*\]|get_http_origin\s*\(|getallheaders\(\)\s*\[\s*['\"]Origin")
_ALLOW_LIST = re.compile(r"in_array\s*\(|array_key_exists\s*\(|allowed_origins|allowlist|whitelist|"
                         r"===\s*['\"]https?://|==\s*['\"]https?://|preg_match\s*\(|is_allowed_http_origin|"
                         r"allowed_http_origins|wp_validate_redirect|parse_url\s*\(", re.I)


def php_cors(repo: str, rel: str, lines: list[str], commit: str) -> list[Finding]:
    if not rel.lower().endswith(".php") or is_test_like(rel):
        return []
    out: list[Finding] = []
    for i, ln in enumerate(lines, 1):
        m = _ACAO.search(ln)
        if not m:
            continue
        value = m.group(2)
        lo, hi = max(0, i - 16), min(len(lines), i + 8)
        window = lines[lo:hi]
        if not any(_ACAC.search(w) for w in lines[max(0, i - 6):min(len(lines), i + 6)]):
            continue
        # the value is the request's Origin: directly, or through a variable set from it nearby
        var = re.search(r"\$([A-Za-z_][A-Za-z0-9_]*)", value)
        from_origin = bool(_ORIGIN_SRC.search(value))
        if not from_origin and var:
            setter = re.compile(rf"\${re.escape(var.group(1))}\s*=")
            from_origin = any(setter.search(w) and _ORIGIN_SRC.search(w) for w in lines[lo:i])
        if not from_origin:
            continue
        if any(_ALLOW_LIST.search(w) for w in lines[lo:i]):
            continue
        out.append(Finding(
            repo=repo, rule="php.cors-reflection", bug_class="CORS origin reflection with credentials",
            path=rel, line=i, commit=commit, severity="high", source="builtin",
            message=(f"`{rel}` copies the caller's Origin header into Access-Control-Allow-Origin and also "
                     f"sends Access-Control-Allow-Credentials: true, with no allow-list. Any website can make "
                     f"a logged-in visitor's browser call this endpoint and read the answer."),
            snippet=snippet_around(lines, i, 8, 4),
            evidence={"chain_parts": 2, "window_start": lo + 1}))
    return out


_HOOK = re.compile(r"""add_action\s*\(\s*['"](wp_ajax_nopriv_[\w-]+|parse_request|init|template_redirect|"""
                   r"""rest_api_init|wp_loaded)['"]\s*,\s*(?:array\s*\(\s*\$this\s*,\s*|\[\s*\$this\s*,\s*)?['"]([\w]+)['"]""")
_OPEN_REST = re.compile(r"""['"]permission_callback['"]\s*=>\s*['"]__return_true['"]""")
_READS_BODY = re.compile(r"php://input|\$_POST\b|\$_REQUEST\b|->get_json_params\(|->get_body\(|json_decode\s*\(\s*file_get_contents")
_AUTHZ = re.compile(r"check_ajax_referer|wp_verify_nonce|check_admin_referer|current_user_can|is_user_logged_in|"
                    r"wp_get_current_user\(\)\s*->\s*exists|verify_signature|hash_equals", re.I)


def _function_body(lines: list[str], name: str) -> tuple[int, list[str]]:
    rx = re.compile(rf"function\s+{re.escape(name)}\s*\(")
    for i, ln in enumerate(lines):
        if rx.search(ln):
            depth, body, started = 0, [], False
            for ln2 in lines[i:i + 400]:
                body.append(ln2)
                depth += ln2.count("{") - ln2.count("}")
                started = started or "{" in ln2
                if started and depth <= 0:
                    break
            return i + 1, body
    return 0, []


def php_unauth_endpoint(repo: str, rel: str, lines: list[str], commit: str) -> list[Finding]:
    if not rel.lower().endswith(".php") or is_test_like(rel):
        return []
    out: list[Finding] = []
    seen: set[str] = set()
    for i, ln in enumerate(lines, 1):
        m = _HOOK.search(ln)
        if not m or m.group(2) in seen:
            continue
        hook, fn = m.group(1), m.group(2)
        start, body = _function_body(lines, fn)
        if not body:
            continue
        text = "\n".join(body)
        if not _READS_BODY.search(text) or _AUTHZ.search(text):
            continue
        if hook in ("init", "wp_loaded", "parse_request", "template_redirect") and \
                not re.search(r"REQUEST_METHOD|REQUEST_URI|\$_GET|\$_POST|php://input", text):
            continue
        seen.add(fn)
        out.append(Finding(
            repo=repo, rule="php.unauth-endpoint", bug_class="Request handler anyone can call",
            path=rel, line=start, commit=commit, severity="medium", source="builtin",
            message=(f"`{fn}()` in `{rel}` runs on `{hook}` for any visitor, reads the request body and "
                     f"checks no nonce or capability. Look at what it does with that data."),
            snippet=snippet_around(lines, start, 2, 14),
            evidence={"hook": hook, "handler": fn, "chain_parts": 1}))
    for i, ln in enumerate(lines, 1):
        if _OPEN_REST.search(ln):
            out.append(Finding(
                repo=repo, rule="php.unauth-endpoint", bug_class="REST route anyone can call",
                path=rel, line=i, commit=commit, severity="medium", source="builtin",
                message=f"`{rel}` registers a REST route with permission_callback __return_true. Look at what it changes.",
                snippet=snippet_around(lines, i, 8, 4), evidence={"hook": "rest", "chain_parts": 1}))
    return out


# ------------------------------------------------------------------ 4. mobile app settings (Dec 28)
_MANIFEST = re.compile(r"(^|/)AndroidManifest\.xml$")
_PLIST = re.compile(r"(^|/)Info\.plist$")
_APP_SKIP = re.compile(r"(^|/)(samples?|examples?|demo|test[s]?|androidTest|debug)(/|$)", re.I)


def mobile_config(repo: str, rel: str, lines: list[str], commit: str) -> list[Finding]:
    """Release-build app settings that weaken the app (watch list: whether it matters depends on the
    app, so the AI read and the reviewer decide)."""
    if _APP_SKIP.search(rel) or is_test_like(rel):
        return []
    text = "\n".join(lines)
    out: list[Finding] = []

    def add(rule, line, what):
        out.append(Finding(repo=repo, rule=rule, bug_class="Insecure mobile app setting", path=rel, line=line,
                           commit=commit, severity="medium", source="builtin",
                           message=f"`{rel}`: {what}", snippet=snippet_around(lines, line, 3, 3),
                           evidence={"chain_parts": 1}))
    if _MANIFEST.search(rel):
        for i, ln in enumerate(lines, 1):
            if re.search(r'android:debuggable\s*=\s*"true"', ln):
                add("mobile.android-debuggable", i, "the app is built debuggable, so anyone with the phone can attach a debugger and read its data.")
            if re.search(r'android:usesCleartextTraffic\s*=\s*"true"', ln):
                add("mobile.android-cleartext", i, "the app allows plain-HTTP traffic, which anyone on the network can read or change.")
        # a content provider shared with every app, with no permission guarding it
        for m in re.finditer(r"<provider\b[^>]*>", text, re.S):
            tag = m.group(0)
            if re.search(r'android:exported\s*=\s*"true"', tag) and not re.search(r"android:(read|write)?[Pp]ermission\s*=", tag):
                line = text[:m.start()].count("\n") + 1
                add("mobile.android-exported-provider", line,
                    "a content provider is exported with no permission, so any app on the phone can read or change what it serves.")
    elif _PLIST.search(rel):
        for i, ln in enumerate(lines, 1):
            if "NSAllowsArbitraryLoads" in ln and i < len(lines) and "<true/>" in lines[i]:
                add("mobile.ios-ats-off", i, "App Transport Security is turned off, so the app may send data over plain HTTP.")
    return out


# ------------------------------------------------------------------ entry point
def check(repo: str, clone: Path, files: list[str], commit: str) -> list[Finding]:
    out: list[Finding] = []
    for rel in files:
        suf = Path(rel).suffix.lower()
        if not (suf in _C_EXT or suf == ".php" or _SDKCONFIG.search(rel) or _MANIFEST.search(rel) or _PLIST.search(rel)):
            continue
        p = clone / rel
        try:
            if not p.is_file() or p.stat().st_size > MAX_BYTES:
                continue
        except OSError:
            continue
        lines = read_lines(p)
        if _SDKCONFIG.search(rel):
            out += firmware_config(repo, rel, lines, commit)
        elif _MANIFEST.search(rel) or _PLIST.search(rel):
            out += mobile_config(repo, rel, lines, commit)
        elif suf == ".php":
            out += php_cors(repo, rel, lines, commit)
            out += php_unauth_endpoint(repo, rel, lines, commit)
        else:
            out += c_key_arrays(repo, rel, lines, commit)
    return out
