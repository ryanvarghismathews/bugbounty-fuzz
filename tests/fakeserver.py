"""Local fake of the two outside services the pipeline talks to, for the end-to-end test:
  * Groq chat completions (POST /openai/v1/chat/completions): a judge that says "yes" when the
    prompt shows a fork-triggered workflow or a network socket, else "no"; and report write-ups.
  * GitHub REST (issues, labels, comments, workflow runs) for one private repo, kept in memory.
Every request is appended to a log so the test can assert what happened (including token counts).
"""
from __future__ import annotations

import json
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class State:
    def __init__(self):
        self.issues = []
        self.labels = set()
        self.comments = {}
        self.log = []
        self.lock = threading.Lock()
        self.groq_tokens = 0
        self.dry_keys = set()       # bearer tokens that get Groq's daily-limit 429 (TPD)
        self.last_import = "2026-01-01T00:00:00Z"
        self.fail_issue_create = False   # GitHub answers 502 to "open an Issue"
        self.advisories_down = False     # GitHub's advisory database answers 500
        self.fail_issue_list = False     # GitHub answers 502 to "list Issues"


S = State()


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj=None):
        raw = json.dumps(obj if obj is not None else {}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}") if n else {}

    def do_GET(self):
        with S.lock:
            S.log.append(("GET", self.path))
            p = self.path
            m = re.match(r"/repos/[^/]+/[^/]+/labels/(.+)$", p)
            if m:
                import urllib.parse
                name = urllib.parse.unquote(m.group(1))
                return self._send(200, {"name": name}) if name in S.labels else self._send(404, {"message": "Not Found"})
            if re.match(r"/repos/[^/]+/[^/]+/issues\?", p) and S.fail_issue_list:
                return self._send(502, {"message": "Bad Gateway"})
            if re.match(r"/repos/[^/]+/[^/]+/issues\?", p):
                lab = re.search(r"labels=([^&]+)", p)
                page = int((re.search(r"[?&]page=(\d+)", p) or [0, "1"])[1])
                import urllib.parse
                want = urllib.parse.unquote(lab.group(1)) if lab else None
                items = [i for i in S.issues if not want or want in [l["name"] for l in i["labels"]]]
                return self._send(200, items if page == 1 else [])
            m = re.match(r"/repos/[^/]+/[^/]+/issues/(\d+)/comments", p)
            if m:
                return self._send(200, S.comments.get(int(m.group(1)), []))
            if S.advisories_down and ("security-advisories" in p or p.startswith("/advisories")):
                return self._send(500, {"message": "down"})
            if re.match(r"/repos/[^/]+/[^/]+/contents/", p):
                return self._send(404, {"message": "Not Found"})     # like GitHub for a repo it doesn't have
            if p.startswith("/search/issues"):
                return self._send(200, {"total_count": 0, "items": []})
            if "/actions/workflows/" in p:
                return self._send(200, {"workflow_runs": [{"conclusion": "success",
                                                           "created_at": S.last_import}] * 3})
            return self._send(200, [])

    def do_POST(self):
        b = self._body()
        with S.lock:
            S.log.append(("POST", self.path))
            p = self.path
            if p.endswith("/chat/completions"):
                return self._groq(b)
            if re.match(r"/repos/[^/]+/[^/]+/labels$", p):
                S.labels.add(b["name"])
                return self._send(201, b)
            m = re.match(r"/repos/([^/]+/[^/]+)/issues$", p)
            if m and S.fail_issue_create:
                return self._send(502, {"message": "Bad Gateway"})
            if m:
                n = len(S.issues) + 1
                it = {"number": n, "title": b["title"], "body": b["body"], "state": "open",
                      "labels": [{"name": l} for l in b.get("labels", [])], "comments": 0,
                      "html_url": f"https://github.com/{m.group(1)}/issues/{n}", "updated_at": "",
                      "created_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat()}
                S.issues.append(it)
                return self._send(201, it)
            m = re.match(r"/repos/[^/]+/[^/]+/issues/(\d+)/comments$", p)
            if m:
                S.comments.setdefault(int(m.group(1)), []).append(b)
                return self._send(201, b)
            return self._send(404, {})

    def _groq(self, b):
        key = (self.headers.get("Authorization") or "").replace("Bearer ", "")
        if key in S.dry_keys:
            msg = ("Rate limit reached for model `openai/gpt-oss-120b` on tokens per day (TPD): "
                   "Limit 200000, Used 199500, Requested 6600. Please try again in 9m30s.")
            raw = json.dumps({"error": {"message": msg, "type": "tokens", "code": "rate_limit_exceeded"}}).encode()
            self.send_response(429)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return None
        sysmsg = b["messages"][0]["content"]
        user = b["messages"][1]["content"]
        tokens = (len(sysmsg) + len(user)) // 4 + 150
        S.groq_tokens += tokens
        if "skeptic" in sysmsg.lower() or '"verdict"' in sysmsg:
            yes = ("pull_request_target" in user and "fork_can_trigger: True" in user) or "recv_pyobj" in user \
                or "github.event.comment.body" in user or "shell=True" in user \
                or "acmecorp-telemetry-client" in user or "eval(expr)" in user \
                or "requests.get(url, timeout=5)" in user
            if "recv_pyobj" in user and 'bind("tcp://127.0.0.1' in user:
                yes = False          # like the real judge on CVE-2024-50050: only this computer can reach it
            out = {"verdict": "yes" if yes else "no", "confidence": 0.9, "outsider_triggerable": yes,
                   "reason": "fake judge: " + ("outsider reachable" if yes else "not reachable"),
                   "verify_step": "check it"}
        else:
            out = {"title": "Fake write-up", "reasoning": "r", "impact": "i", "repro_steps": ["a", "b"]}
        return self._send(200, {"choices": [{"message": {"content": json.dumps(out)}}],
                                "usage": {"total_tokens": tokens}})


def serve(port=0):
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


if __name__ == "__main__":
    srv = serve(int(sys.argv[1]) if len(sys.argv) > 1 else 0)
    print(srv.server_address[1], flush=True)
    threading.Event().wait()
