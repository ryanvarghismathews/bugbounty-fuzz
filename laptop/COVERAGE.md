# What the scanner looks for (coverage map, Dec 28)

Every bug type Meta's bounty pays for in open-source code, and what in the scanner covers it, by
language. "AI" means the aimed AI read: it reads each repo's riskiest files with a checklist for
that kind of file (`scanner/aimed.py`), so it covers every language but only as many files a day as
the free Groq quota allows (about 30 to 40). Each check has a test in `tests/`; the test files are
named in the last column.

Languages in the scanned repos: Python, JavaScript/TypeScript, C/C++, PHP, Go, Java/Kotlin, Rust,
Ruby, Swift/Objective-C, plus GitHub Actions YAML and config files.

| Bug type | Rule tools (no AI) | Languages they cover | AI checklist | Tests |
|---|---|---|---|---|
| CI/CD: fork code run with secrets, token theft, expression injection, comment commands, repo-jacking | `ci.py`, zizmor, local semgrep rules | GitHub Actions YAML | ci | test_hardening, drill, test_recall_dec28 |
| Dependency confusion and unclaimed names (PyPI, npm, crates.io, RubyGems, Go modules, domains, buckets) | `depconf.py`, `supplyext.py`, weekly light recheck | all manifest types | - | test_depconf, test_supplyext, test_newchecks_dec28 |
| Docs-site address takeover | `docsite.py` | any repo with docs settings | - | test_newchecks_dec28 |
| Secrets and keys in code (API keys, tokens, private key files) | builtin patterns, gitleaks, trufflehog | all text files | crypto | test_recall_dec28 |
| Private-key bytes written into source | `extrachecks.py` | C/C++ | crypto | test_recall_dec28 |
| Secrets shipped in published packages | `pubpkg.py` | npm, PyPI | - | test_newchecks_dec28 |
| Command and code injection | builtin Python checks, CodeQL, semgrep | Python, JS/TS, Go, Ruby (CodeQL); Java, PHP, Kotlin, Rust, C (semgrep) | exec, web | drill |
| Unsafe deserialization reachable from the network | builtin Python checks, CodeQL, semgrep | Python, Java, PHP, Ruby | exec | drill |
| SSRF, path traversal, open redirect | builtin Python checks, CodeQL, semgrep | Python, JS/TS, Go, Ruby, Java, PHP | web | drill |
| SQL and template injection | CodeQL, semgrep | Python, JS/TS, Go, Ruby, Java, PHP | web | (tool's own tests) |
| XSS and DOM bugs (postMessage, unsafe HTML) | CodeQL, semgrep, local rules | JS/TS, PHP | web | (tool's own tests) |
| CORS that echoes the Origin with credentials | `extrachecks.py`, local rules | PHP, Python | web | test_recall_dec28 |
| Missing login, nonce or permission checks (auth bypass, IDOR, CSRF) | `extrachecks.py` (open WordPress handlers); otherwise AI only | PHP; AI for the rest | web | test_recall_dec28 |
| Business-logic bugs (session or event poisoning, data written where it shouldn't be) | AI only | all | web | test_aimed_dec28 |
| Crypto misuse (unchecked signatures, weak randomness, JWT none, nonce reuse) | local rules (JWT, weak hash), semgrep | Python, JS/TS, Java | crypto | (tool's own tests) |
| Firmware settings (watchdogs, secure boot, flash encryption, JTAG) | `extrachecks.py`, local rules | ESP-IDF sdkconfig | firmware | test_recall_dec28 |
| Memory bugs in C/C++ that parse packets or radio input | local rules, semgrep `p/c` | C/C++ | native | (tool's own tests) |
| Mobile app settings (debuggable, plain HTTP, exported providers, iOS ATS) | `extrachecks.py` | AndroidManifest.xml, Info.plist | mobile | test_recall_dec28 |
| Mobile code (WebView bridges, deep links, intents) | local rules, semgrep `p/kotlin`, `p/java` | Java/Kotlin | mobile | (tool's own tests) |
| AI/LLM apps (model output run as code, unsanitized tool calls) | local rules | Python | exec | (tool's own tests) |
| Unfixed copies of fixed or confirmed bugs | `variants.py` (daily fix commits, weekly confirmed-bug lines) | all | - | test_aimed_dec28 |

## Gaps that remain

- **Logic and access-control bugs** (who may call what, what happens to the data) have no rule tool
  outside PHP/WordPress. Only the aimed AI read finds them, and only in the riskiest files it has
  quota for.
- **C/C++, Java, Kotlin and Swift** get no CodeQL, since CodeQL needs to build them. They rely on
  semgrep, the local rules and the AI read.
- **Swift/Objective-C** code has no rule pack; only the app settings check and the AI read.
- **Bugs that need the running product** (a live server's settings, an app's real traffic) are out
  of reach for any code scanner.
- The free quota bounds the AI read: about 30 to 40 files a day across all repos.
