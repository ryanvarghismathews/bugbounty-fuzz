#!/usr/bin/env python3
"""Aimed AI read (Dec 28): read the riskiest files of each repo with a checklist of the bug kinds
that file type tends to have, the way a person prompts Claude with a goal in mind.

Why: the free AI read had been off (deepread.detect = false), so every lead came from rule tools,
and the bugs a person finds by reading with a goal in mind (request handlers, keys, workflows) were
missed. The free Groq quota
(about 200K tokens a day per account) covers some 30 to 40 files a day, so the files have to be
the right ones:

1. rank every file of a repo by its path (one GitHub tree call, no download);
2. fetch only the best few (raw.githubusercontent.com, no API quota), rank again by what they hold;
3. read the top files with the strongest free model, each with its own checklist; a file is read
   again only when it changes (its blob sha is kept), so rescans cost nothing for unchanged code;
4. findings become ai.* leads that go through the same facts, value and judge steps as the rest.

Mid-risk files may go to a smaller model on its own quota ([aimed].small_providers), so the big
model's quota stays for the riskiest files.
"""
from __future__ import annotations

import re
from pathlib import PurePosixPath

from .common import is_test_like

# ------------------------------------------------------------------ what to look for, per kind
CHECKLISTS = {
    "ci": ("GitHub Actions workflow on a privileged trigger. Check: does it check out or run code from "
           "a fork or PR (pull_request_target, workflow_run, issue_comment) while secrets or a write token "
           "are reachable; is a token left in .git/config or the environment for later steps; does "
           "outsider text (titles, branch names, comments) reach a shell or script; artifact or cache "
           "poisoning from an untrusted run; a comment command without a permission check."),
    "web": ("Request handler. Check: can an outsider call it with no login, nonce or capability check; "
            "CORS that echoes the Origin with credentials; data from the request written to sessions, "
            "settings, files, the database or sent to another service (session or event poisoning, PII "
            "injection); SSRF, open redirect, path traversal, SQL/command/template injection, IDOR, "
            "missing CSRF protection, secrets or personal data in responses."),
    "crypto": ("Authentication or crypto code. Check: private keys, seeds or shared secrets in the code; "
               "one key shared by every device or install; signatures, MACs or certificates not checked or "
               "checked with a non-constant-time compare; nonce or IV reuse; weak randomness; downgrade "
               "or fallback to an unauthenticated mode an attacker can force; tokens that never expire."),
    "firmware": ("Device firmware or its settings. Check: updates (OTA) accepted without a signature check; "
                 "debug ports, consoles or JTAG left on; secure boot or flash encryption off or in a "
                 "development mode; watchdogs off; Bluetooth or Wi-Fi pairing without authentication; "
                 "hardcoded credentials; buffers filled from radio or network input without a length check."),
    "exec": ("Code that runs commands, evaluates code or loads serialized data. Check whether input from "
             "outside (network, uploaded files, PR content, environment an outsider controls) reaches "
             "subprocess/os.system/eval/exec/child_process, pickle/torch.load/yaml.load/unserialize, "
             "or a shell string, and what an outsider gets."),
    "mobile": ("Mobile app or SDK code. Check: exported activities, services, receivers or providers "
               "that act on intents from other apps; deep links or URL schemes that log in, take tokens or "
               "open pages without checking where they came from; WebView JavaScript bridges or file access "
               "reachable by web content; tokens or keys kept in plain storage or logs; certificate checks "
               "turned off; intent redirection and pending intents others can fill in."),
    "native": ("C/C++ that parses input. Check: memcpy/strcpy/sprintf or array indexing with a length that "
               "comes from a packet, file or message; integer overflow in size math; use after free; "
               "format strings from input; who can send that input (network, Bluetooth, USB, files)."),
}

# path signals: (kind, regex, points)
_PATH = [
    ("ci", re.compile(r"(^|/)\.github/workflows/[^/]+\.ya?ml$"), 6),
    ("firmware", re.compile(r"(^|/)(sdkconfig[^/]*|Kconfig[^/]*|partitions[^/]*\.csv|[^/]*ota[^/]*\.(c|cc|cpp|h)|"
                            r"[^/]*(boot|bootloader|flash|efuse)[^/]*\.(c|cc|cpp))$", re.I), 4),
    ("crypto", re.compile(r"(auth|login|session|token|jwt|oauth|saml|sso|crypto|cipher|sign|verif|pair|"
                          r"attest|cert|tls|keystore|secret|password|credential|nonce|hmac|noise)", re.I), 3),
    ("web", re.compile(r"(api|route|router|handler|controller|endpoint|server|view|ajax|rest|webhook|"
                       r"bridge|proxy|upload|download|admin|plugin|feed|callback|request|checkout|cart|"
                       r"order|payment|offer|account|user)", re.I), 2),
    ("native", re.compile(r"(parse|parser|decode|packet|proto|ble|gatt|usb|frame|codec|message)[^/]*\."
                          r"(c|cc|cpp|h)$", re.I), 2),
    ("mobile", re.compile(r"(^|/)(AndroidManifest\.xml|Info\.plist)$|(Activity|Receiver|Provider|Service|"
                          r"DeepLink|WebView|Bridge|AppDelegate|SceneDelegate)[^/]*\.(java|kt|swift|m|mm)$"), 4),
]
# content signals: (kind, regex, points per hit, max points)
_CONTENT = [
    ("ci", re.compile(r"pull_request_target|workflow_run|issue_comment|secrets\.[A-Z_]+"), 3, 9),
    ("web", re.compile(r"add_action\s*\(\s*['\"](wp_ajax_|parse_request|rest_api_init|init|woocommerce_api_)|register_rest_route|"
                       r"implements\s+(HttpGetActionInterface|HttpPostActionInterface)|->getParam\(|"
                       r"\$_(POST|GET|REQUEST|SERVER\[['\"]HTTP_)|php://input|@(app|router|bp|api)\.(get|post|put|"
                       r"delete|route)|request\.(args|form|json|data|files)|req\.(body|query|params|headers)|"
                       r"app\.(get|post|put|delete|use)\(|http\.HandleFunc|@(Get|Post|Request)Mapping|"
                       r"Access-Control-Allow", re.I), 2, 10),
    ("crypto", re.compile(r"PRIVATE KEY|ecdsa|ecdh|ed25519|x25519|hmac|\bjwt|unverified|openssl_verify|verify_signature|"
                          r"mbedtls_|psa_|uECC|EVP_|hash_equals|compare_digest|random\.(random|randint)", re.I), 2, 8),
    # request input read in PHP plugins (handlers named ajax_*, WooCommerce/WordPress input helpers)
    ("web", re.compile(r"function\s+ajax_\w+|get_requested_value\(|wc_clean\(|sanitize_text_field\(\s*(wp_unslash\()?\s*\$_"), 1, 3),
    # writes that change a site's data or settings (what an unauthenticated or under-privileged caller wants)
    ("web", re.compile(r"\b(update_option|update_post_meta|update_user_meta|wp_insert_\w+|wp_update_\w+|wp_delete_\w+|"
                       r"set_transient|->save\(|->delete\(|->setData\(|\$wpdb->(insert|update|query))"), 1, 4),
    ("exec", re.compile(r"subprocess\.|os\.system|os\.popen|\beval\(|\bexec\(|child_process|execSync|"
                        r"pickle\.loads?|torch\.load|yaml\.load\(|unserialize\(|shell_exec|proc_open|"
                        r"Runtime\.getRuntime|ProcessBuilder|shell=True"), 2, 8),
    ("native", re.compile(r"\b(memcpy|strcpy|strcat|sprintf|gets|alloca)\s*\(|\brecv\s*\(|ble_gatts|"
                          r"esp_ble|nimble", re.I), 1, 5),
    ("mobile", re.compile(r"android:exported=\"true\"|getIntent\(\)|addJavascriptInterface|setJavaScriptEnabled|"
                          r"evaluateJavascript|WKWebView|openURL|application\(_?:?\s*open|NSAllowsArbitraryLoads|"
                          r"SharedPreferences|UserDefaults|TrustManager|HostnameVerifier"), 2, 8),
    ("firmware", re.compile(r"CONFIG_(SECURE|ESP_INT_WDT|ESP_TASK_WDT|ESP_CONSOLE|BOOTLOADER)|esp_ota_|"
                            r"esp_https_ota|Update\.begin", re.I), 2, 6),
]
CODE_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".go", ".rb", ".php", ".java", ".kt",
            ".c", ".cc", ".cpp", ".h", ".hpp", ".cs", ".rs", ".sh", ".yml", ".yaml", ".swift", ".m", ".mm"}
_SKIP_DIR = re.compile(r"(^|/)(node_modules|vendor|third[-_]?party|external|deps|dist|build|out|docs?|"
                       r"examples?|samples?|demos?|benchmarks?|fixtures?|mocks?|__tests__|migrations|"
                       r"\.git|site-packages|generated|gen)/", re.I)
_CONFIG_NAMES = re.compile(r"(^|/)(sdkconfig[^/]*|Kconfig[^/]*|partitions[^/]*\.csv|AndroidManifest\.xml|Info\.plist)$")


def path_score(path: str, size: int = 0) -> tuple[int, str]:
    """(points, kind) from the path alone; 0 = not worth reading."""
    p = PurePosixPath(path)
    if is_test_like(path) or _SKIP_DIR.search("/" + path):
        return 0, ""
    if p.suffix.lower() not in CODE_EXT and not _CONFIG_NAMES.search(path):
        return 0, ""
    if size and (size > 400_000 or size < 80):
        return 0, ""
    best, kind = 1, "web"
    if p.suffix.lower() in (".c", ".cc", ".cpp", ".h", ".hpp"):
        kind = "native"
    for k, rx, pts in _PATH:
        if rx.search(path):
            if pts > best:
                best, kind = pts, k
    if p.name.lower() in ("setup.py", "conftest.py", "__init__.py") or p.suffix.lower() in (".h", ".hpp"):
        best -= 1
    # a project's entry files (a WordPress plugin's main .php, app.py, server.js, main.c) wire up
    # its endpoints and hooks, whatever they are called
    if path.count("/") == 0 and p.suffix.lower() in (".php", ".py", ".js", ".ts", ".go", ".rb", ".c", ".cc", ".cpp"):
        best += 2
    if re.fullmatch(r"(main|app|server|index|plugin|wsgi|asgi|handler|lambda_function)", p.stem, re.I):
        best += 1
    return max(best, 0), kind


def content_score(path: str, text: str) -> tuple[int, str, list[int]]:
    """(points, kind, signal lines). Points add up across kinds; the kind is the one with most."""
    pts, kind = path_score(path)
    if pts <= 0:
        return 0, "", []
    by_kind: dict[str, int] = {kind: pts}
    lines_hit: list[int] = []
    lines = text.splitlines()
    for k, rx, per, cap in _CONTENT:
        got = 0
        for i, ln in enumerate(lines, 1):
            if rx.search(ln):
                got += per
                lines_hit.append(i)
                if got >= cap:
                    break
        if got:
            by_kind[k] = by_kind.get(k, 0) + got
    if path.endswith((".yml", ".yaml")) and "/.github/workflows/" in "/" + path and \
            not re.search(r"pull_request_target|workflow_run|issue_comment", text):
        by_kind["ci"] = min(by_kind.get("ci", 0), 2)      # plain CI on push/PR: little to steal
    kind = max(by_kind, key=lambda k: by_kind[k])
    return sum(by_kind.values()), kind, sorted(set(lines_hit))


def windows(text: str, hits: list[int], max_chars: int) -> str:
    """Numbered lines of the file; when it is too long, the top of the file plus the parts around the
    risky lines, so the reader sees the code that matters within the token budget."""
    lines = text.split("\n")
    numbered = [f"{i}: {ln}" for i, ln in enumerate(lines, 1)]
    whole = "\n".join(numbered)
    if len(whole) <= max_chars:
        return whole
    keep: set[int] = set(range(0, min(40, len(lines))))
    for h in hits:
        keep.update(range(max(0, h - 30), min(len(lines), h + 40)))
    out, size, last = [], 0, -2
    for i in sorted(keep):
        ln = numbered[i]
        if size + len(ln) + 1 > max_chars:
            break
        if i != last + 1:
            out.append("...")
        out.append(ln)
        size += len(ln) + 1
        last = i
    return "\n".join(out)


def prompt_for(repo: str, path: str, kind: str, body: str) -> str:
    safe = body.replace("</file>", "</ file>").replace("<file>", "< file>")
    return (f"repo: {repo}\npath: {path}\nWhat to look for in this file: {CHECKLISTS.get(kind, CHECKLISTS['web'])}\n"
            f"Lines are numbered; '...' marks lines left out.\n<file>\n{safe}\n</file>")


def pick(tree: list[dict], max_fetch: int) -> list[tuple[int, str, str, int]]:
    """From a GitHub tree listing: [(points, path, blob sha, size)] best first, at most max_fetch."""
    out = []
    for t in tree:
        if not isinstance(t, dict) or t.get("type") != "blob" or not isinstance(t.get("path"), str):
            continue
        pts, _ = path_score(t["path"], int(t.get("size") or 0))
        if pts >= 2:
            out.append((pts, t["path"], str(t.get("sha", "")), int(t.get("size") or 0)))
    out.sort(key=lambda x: (-x[0], x[1].count("/"), x[1]))
    # many near-copies (one sdkconfig per board, one workflow per job) would fill the list: keep a few
    picked, per_name = [], {}
    for x in out:
        name = PurePosixPath(x[1]).name.lower()
        fam = re.sub(r"[._-][^/]*$", "", name) if _CONFIG_NAMES.search(x[1]) else name.rsplit(".", 1)[-1] + ":" + x[1].rsplit("/", 1)[0]
        per_name[fam] = per_name.get(fam, 0) + 1
        if per_name[fam] > (3 if _CONFIG_NAMES.search(x[1]) else 12):
            continue
        picked.append(x)
        if len(picked) >= max_fetch:
            break
    return picked
