#!/usr/bin/env python3
"""Whole-pipeline test with no network and no secrets (run by hand, not by unittest discovery):

    python tests/e2e_pipeline.py <public_repo_dir> <private_repo_dir> [workdir]

Copies both repos to a scratch dir, points GitHub and Groq at tests/fakeserver.py, then runs the real
scripts in order: scan.py on a small fake target -> encrypt_out.py (real age) -> import_drops.py ->
health.py. Scenario 2 makes the first Groq key return Groq's daily-limit 429 and checks the scan fails
over to the second key, records when to retry, and still finishes. Exit 0 only when every check passes.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from tests import fakeserver  # noqa: E402

PWN = """name: pr
on:
  pull_request_target:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm install && npm run build
        env:
          NPM_TOKEN: ${{ secrets.NPM_TOKEN }}
"""
SOCK = """import zmq
ctx = zmq.Context()
s = ctx.socket(zmq.REP)
s.bind("tcp://0.0.0.0:5555")
while True:
    obj = s.recv_pyobj()
    s.send_pyobj(obj)
"""

FAILS: list[str] = []


def check(cond: bool, what: str) -> None:
    print(("  ok   " if cond else "  FAIL ") + what)
    if not cond:
        FAILS.append(what)


def run(cmd, cwd, env, label):
    r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=900)
    tail = (r.stdout + r.stderr)[-1500:]
    if r.returncode != 0:
        print(f"--- {label} exit {r.returncode}\n{tail}")
    return r, tail


def make_target(root: Path) -> Path:
    t = root / "target"
    (t / ".github" / "workflows").mkdir(parents=True)
    (t / ".github" / "workflows" / "pr.yml").write_text(PWN)
    (t / "server").mkdir()
    (t / "server" / "rpc.py").write_text(SOCK)
    (t / "requirements.txt").write_text("python\nos\nrequests==2.31.0\n")
    subprocess.run(["git", "init", "-q"], cwd=t, check=True)
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "add", "-A"], cwd=t, check=True)
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "init"], cwd=t, check=True)
    return t


def point_ai_at(cfg_path: Path, url: str) -> None:
    s = cfg_path.read_text()
    s = s.replace("https://api.groq.com/openai/v1/chat/completions", url)
    s = re.sub(r"seconds_between_calls = \d+", "seconds_between_calls = 0", s)
    cfg_path.write_text(s)


def scenario(name: str, pub_src: Path, priv_src: Path, work: Path, dry_first_key: bool,
             all_dry: bool = False) -> None:
    print(f"\n== {name}")
    fakeserver.S.__init__()
    if dry_first_key:
        fakeserver.S.dry_keys = {"k1"}
    if all_dry:
        fakeserver.S.dry_keys = {"k1", "k2"}
    srv = fakeserver.serve(0)
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"
    w = work / name
    pub, priv = w / "pub", w / "priv"
    ign = shutil.ignore_patterns(".git", "__pycache__", "reports")
    shutil.copytree(pub_src, pub, ignore=ign)
    shutil.copytree(priv_src, priv, ignore=ign)
    for d in (pub, priv):
        point_ai_at(d / "config.toml", f"{base}/openai/v1/chat/completions")
    shutil.rmtree(pub / "drops", ignore_errors=True)
    (pub / "drops").mkdir()
    for f in ("state/state.json",):
        p = priv / f
        st = json.loads(p.read_text()) if p.exists() else {}
        st["imported_drops"], st["imported_fps"] = [], []
        p.write_text(json.dumps(st))
    (pub / "state" / "state.json").write_text("{}")
    target = make_target(w)
    key = subprocess.run(["age-keygen"], capture_output=True, text=True, check=True).stdout
    priv_key = [ln for ln in key.splitlines() if ln.startswith("AGE-SECRET-KEY")][0]
    pub_key = [ln.split(": ")[1] for ln in key.splitlines() if "public key" in ln][0]
    (pub / "scan_pubkey.txt").write_text(pub_key + "\n")

    env = {k: v for k, v in os.environ.items() if not k.startswith(("GROQ", "CEREBRAS", "CLOUDFLARE", "CF_",
                                                                       "OPENROUTER", "GEMINI", "GITHUB", "GH_"))}
    env.update({"GROQ_API_KEY": "k1", "GROQ_API_KEY2": "k2", "TOKEN_POOL": "code-scan",
                "GITHUB_API_URL": base, "PYTHONDONTWRITEBYTECODE": "1"})
    date = "2026-12-14"
    r, tail = run([sys.executable, "scan.py", "--offline", "--no-issues", "--skip-variants", "--skip-orgs",
                   "--skip-clones", "--local-target", f"{target}=meta-llama/fake-target", "--date", date],
                  pub, env, "scan")
    check(r.returncode == 0, "scan.py exits 0")
    rep = pub / "reports" / date
    reported = sorted(p.name for p in rep.glob("F*")) if rep.exists() else []
    check(len(reported) >= 1, f"scan reported at least one finding ({len(reported)})")
    st = json.loads((pub / "state" / "state.json").read_text())
    led = st.get("token_ledger") or {}
    check(led.get("date") is not None, "token ledger written to public state")
    check("health" in st and st["health"].get("errors", 0) == 0, "health snapshot saved, 0 errors")
    if all_dry:
        fj = json.loads((rep / "findings.json").read_text())
        check(len(fj["reported"]) >= 1 and all((x.get("evidence") or {}).get("judge") == "deferred"
                                                for x in fj["reported"]),
              "out of tokens: lead still goes into the drop, marked for the private judge")
        r, _ = run([sys.executable, "scanner/encrypt_out.py", f"reports/{date}", "scan_pubkey.txt", "drops"],
                   pub, env, "encrypt")
        ienv = dict(env, AGE_PRIVATE_KEY=priv_key, GITHUB_TOKEN="fake", GITHUB_REPOSITORY="me/private")
        ienv.pop("TOKEN_POOL")
        r, _ = run([sys.executable, "scanner/import_drops.py", str(pub)], priv, ienv, "import (no tokens)")
        pst = json.loads((priv / "state" / "state.json").read_text())
        leads = [i for i in fakeserver.S.issues if any(l["name"] == "lead" for l in i["labels"])]
        check(r.returncode == 0, "import exits 0 with no tokens")
        check(len(leads) == 0, "no Issue for an unjudged lead")
        check(len(pst.get("unjudged") or {}) == 1, "lead waits in the private judge queue")
        check(len(pst.get("imported_drops") or []) == 1, "drop marked imported (lead is safe in state)")
        fakeserver.S.dry_keys = set()          # Groq's daily limit resets
        led_p = pst.get("token_ledger") or {}
        led_p["dry"], led_p["dry_until"] = [], {}
        (priv / "state" / "state.json").write_text(json.dumps(pst))
        r, _ = run([sys.executable, "scanner/import_drops.py", str(pub)], priv, ienv, "import (tokens back)")
        pst = json.loads((priv / "state" / "state.json").read_text())
        leads = [i for i in fakeserver.S.issues if any(l["name"] == "lead" for l in i["labels"])]
        check(r.returncode == 0, "next import exits 0")
        check(len(leads) == 1, f"queued lead judged privately and opened as an Issue ({len(leads)})")
        check(not (pst.get("unjudged") or {}), "judge queue empty again")
        check(bool(leads) and "Is it worth sending?" in leads[0]["body"], "Issue shows the 3-question checklist")
        sub = list((priv / "reports" / "imported").glob("F*/SUBMIT_TO_META.md"))
        check(len(sub) == 1 and "not answered yet" not in sub[0].read_text() and "**Yes**" in sub[0].read_text(),
              "SUBMIT_TO_META.md rewritten with the checklist answers")
        check(int(((pst.get("token_ledger") or {}).get("used") or {}).get("groq", 0)) > 0,
              "private judge spent its own token share")
        r, _ = run([sys.executable, "scanner/import_drops.py", str(pub)], priv, ienv, "import again")
        leads2 = [i for i in fakeserver.S.issues if any(l["name"] == "lead" for l in i["labels"])]
        check(len(leads2) == 1, "no duplicate Issue on the next hour")
        srv.shutdown()
        return
    if dry_first_key:
        check("groq" in (led.get("dry") or []), "first key marked dry after its daily 429")
        check("groq" in (led.get("dry_until") or {}), "retry time recorded for the dry key")
        check(int((led.get("used") or {}).get("groq2", 0)) > 0, "judge failed over to the second key")
        check(int((led.get("used") or {}).get("groq", 0)) == 0, "no tokens counted on the dry key")
    else:
        check(int((led.get("used") or {}).get("groq", 0)) > 0, "judge used the first key")
    blob = json.dumps(st)
    check("recv_pyobj" not in blob and "NPM_TOKEN" not in blob, "no finding text leaks into public state")

    r, _ = run([sys.executable, "scanner/encrypt_out.py", f"reports/{date}", "scan_pubkey.txt", "drops"],
               pub, env, "encrypt")
    drops = sorted((pub / "drops").glob("*.age"))
    check(r.returncode == 0 and len(drops) == 1, "one encrypted drop written")
    check(not any(b"recv_pyobj" in d.read_bytes() for d in drops), "drop is ciphertext")

    ienv = dict(env, AGE_PRIVATE_KEY=priv_key, GITHUB_TOKEN="fake", GITHUB_REPOSITORY="me/private")
    ienv.pop("TOKEN_POOL")
    r, tail = run([sys.executable, "scanner/import_drops.py", str(pub)], priv, ienv, "import")
    check(r.returncode == 0, "import_drops.py exits 0")
    pst = json.loads((priv / "state" / "state.json").read_text())
    check(drops[0].name in pst.get("imported_drops", []), "drop recorded as imported")
    leads = [i for i in fakeserver.S.issues if any(l["name"] == "lead" for l in i["labels"])]
    check(len(leads) >= 1, f"lead Issue opened on the fake GitHub ({len(leads)})")
    r, _ = run([sys.executable, "scanner/import_drops.py", str(pub)], priv, ienv, "import again")
    leads2 = [i for i in fakeserver.S.issues if any(l["name"] == "lead" for l in i["labels"])]
    check(r.returncode == 0 and len(leads2) == len(leads), "second import adds no duplicate Issues")

    fakeserver.S.last_import = "2026-01-01T00:00:00Z"        # import "stalled" long ago
    henv = dict(ienv, PUBLIC_REPO="me/public")
    r, tail = run([sys.executable, "scanner/health.py", str(pub)], priv, henv, "health")
    check(r.returncode == 0, "health.py exits 0")
    probs = json.loads(r.stdout[r.stdout.index("{"):r.stdout.rindex("}") + 1])["problems"]
    check(any("import-drops: last run" in p for p in probs), "health flags the stalled import")
    mon = [i for i in fakeserver.S.issues if any(l["name"] == "monitor" for l in i["labels"])]
    check(len(mon) == 1, "one health alert Issue opened")
    r, _ = run([sys.executable, "scanner/health.py", str(pub)], priv, henv, "health again")
    mon2 = [i for i in fakeserver.S.issues if any(l["name"] == "monitor" for l in i["labels"])]
    check(r.returncode == 0 and len(mon2) == 1, "second health run the same day opens no second Issue")
    check(not fakeserver.S.comments.get(mon[0]["number"]), "and adds no same-day comment to it")
    srv.shutdown()


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    pub_src, priv_src = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    work = Path(sys.argv[3]) if len(sys.argv) > 3 else Path(tempfile.mkdtemp(prefix="e2e-"))
    work.mkdir(parents=True, exist_ok=True)
    if not shutil.which("age") or not shutil.which("age-keygen"):
        print("needs age and age-keygen on PATH")
        return 2
    scenario("normal", pub_src, priv_src, work, dry_first_key=False)
    scenario("groq-key1-dry", pub_src, priv_src, work, dry_first_key=True)
    scenario("scan-out-of-tokens", pub_src, priv_src, work, dry_first_key=False, all_dry=True)
    print(f"\n{'ALL PASSED' if not FAILS else str(len(FAILS)) + ' FAILED: ' + '; '.join(FAILS)}")
    return 0 if not FAILS else 1


if __name__ == "__main__":
    sys.exit(main())
