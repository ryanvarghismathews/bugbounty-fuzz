# bugbounty-fuzz

Near-continuous fuzzing of Meta open-source C/C++ libraries, on a **public** repo so it uses
**unlimited** free GitHub Actions minutes. Companion to the private `bugbounty` scanner.

## How it works

- `.github/workflows/fuzz.yml` runs every 6 hours (a single Actions job caps at 6h), each run
  fuzzing for ~5h via OSS-Fuzz. The corpus is cached between runs, so coverage keeps growing —
  effectively always on.
- Targets are listed in `fuzz_targets.toml` (OSS-Fuzz project names in Meta scope: `zstd`, `rocksdb`).
- **Redacted:** because this repo is public, a crash is reported as only project/fuzzer/class in a
  `fuzz-lead` Issue — the reproducer input and sanitizer log are never stored here.

## When a crash is found

1. You get a `fuzz-lead` Issue here naming the project/fuzzer.
2. In your **private** `bugbounty` repo, run the fuzz job manually (Actions → bounty-scan →
   Run workflow → tick `run_fuzz`) for that project to regenerate the actual PoC input + trace.
3. Check the OSS-Fuzz issue tracker for duplicates before reporting to Meta.

## Notes

- Keep this repo public for unlimited minutes. No secrets are used here.
- GitHub may delay scheduled runs under load and disables schedules after 60 days with no repo
  activity; an occasional commit or manual run keeps it alive.
- These libraries are already fuzzed by Google's OSS-Fuzz, so new crashes are rare and often
  duplicates. This is a low-yield, free background search.
