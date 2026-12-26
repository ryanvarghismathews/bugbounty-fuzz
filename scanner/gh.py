"""Minimal read-mostly GitHub REST client (urllib only).

The token is used ONLY for API calls to api.github.com. It is never put in a
git URL, never written to disk, and never passed to scanning tools.
"""
from __future__ import annotations

import base64
import http.client
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from .common import log

API = os.environ.get("GITHUB_API_URL") or "https://api.github.com"   # Actions sets this; tests point it at a fake


class GitHub:
    def __init__(self, token: str | None = None, offline: bool = False):
        self.token = token or os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        self.offline = offline
        self.calls = 0
        self.disabled_reason = ""
        self.last_status = 0

    # ---------- low level ----------
    def _req(self, method: str, url: str, body: dict | None = None,
             accept: str = "application/vnd.github+json"):
        if self.offline or self.disabled_reason:
            self.last_status = 0   # "unknown": never let a caller read an older call's 404 as this one's
            return None, {}
        if not url.startswith("http"):
            url = API + url
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Accept": accept, "X-GitHub-Api-Version": "2022-11-28",
                   "User-Agent": "meta-bounty-scanner"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if data is not None:
            headers["Content-Type"] = "application/json"
        for attempt in range(3):
            req = urllib.request.Request(url, data=data, method=method, headers=headers)
            try:
                self.calls += 1
                with urllib.request.urlopen(req, timeout=30) as r:
                    self.last_status = r.status
                    raw = r.read()
                    hdrs = {k.lower(): v for k, v in r.headers.items()}
                    try:
                        return (json.loads(raw) if raw else {}), hdrs
                    except ValueError:   # cut-off or non-JSON body: treat as a failed call
                        self.last_status = 0
                        log(f"GitHub API {method} {url} -> unreadable reply")
                        return None, hdrs
            except urllib.error.HTTPError as e:
                hdrs = {k.lower(): v for k, v in (e.headers or {}).items()}
                self.last_status = e.code
                if e.code in (403, 429) and (hdrs.get("x-ratelimit-remaining") == "0"
                                             or "retry-after" in hdrs):
                    wait = int(hdrs.get("retry-after", "0") or 0)
                    reset = int(hdrs.get("x-ratelimit-reset", "0") or 0)
                    wait = max(wait, reset - int(time.time()))
                    if 0 < wait <= 90:
                        log(f"rate limited, sleeping {wait}s")
                        time.sleep(wait + 1)
                        continue
                    if "/search/" in url:  # separate, small quota: don't stop other API work
                        log("GitHub search rate limit reached; skipping this search")
                        return None, hdrs
                    log("GitHub API rate limit reached; skipping remaining API work this run")
                    self.disabled_reason = "rate-limit"
                    return None, hdrs
                if e.code in (404, 409, 410, 451):
                    return None, hdrs
                # never repeat a write: GitHub often creates the Issue and still answers 502, and a
                # retry would open a duplicate
                if e.code >= 500 and attempt < 2 and method == "GET":
                    time.sleep(3)
                    continue
                log(f"GitHub API {method} {url} -> HTTP {e.code}")
                return None, hdrs
            except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as e:
                self.last_status = 0
                if method != "GET":   # a write may have gone through: don't repeat it, don't stop the API
                    log(f"GitHub API {method} {url} failed ({e.__class__.__name__}); not retried")
                    return None, {}
                if attempt < 2:
                    time.sleep(2)
                    continue
                log(f"GitHub API unreachable ({e}); continuing without API")
                self.disabled_reason = "network"
                return None, {}
        return None, {}

    def get(self, url: str, **kw):
        return self._req("GET", url, **kw)[0]

    SHORT_LISTING = 30   # fewer repos than this from an org listing is treated as possibly broken

    def paginate(self, url: str, limit: int = 1000, key: str | None = None):
        out = []
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}per_page=100"
        while url and len(out) < limit:
            data, hdrs = self._req("GET", url)
            if data is None:
                break
            # an odd answer (a list where an object was expected, from a proxy or an API change)
            # ends the listing instead of crashing the whole batch
            items = (data.get(key, []) if isinstance(data, dict) else []) if key else data
            if not isinstance(items, list):
                break
            out.extend(items)
            m = re.search(r'<([^>]+)>;\s*rel="next"', hdrs.get("link", ""))
            url = m.group(1) if m else None
        return out[:limit]

    # ---------- helpers ----------
    def org_repos(self, org: str, limit: int = 3000):
        # sort=pushed => freshest repos first, so a cap keeps the most-recently-changed (where new
        # bugs live) and skips the long stale tail of huge orgs like facebookresearch.
        out = self.paginate(f"/orgs/{org}/repos?type=public&sort=pushed", limit=limit)
        status = self.last_status
        self.list_sources = {"org": len(out)}
        if len(out) < self.SHORT_LISTING and not self.disabled_reason:
            # the org listing failed or came back suspiciously short (seen: 1 repo for a big org).
            # Two other listings give the same repo fields; keep every repo any of them shows.
            seen = {r.get("full_name") for r in out if isinstance(r, dict)}
            more = self.paginate(f"/users/{urllib.parse.quote(org)}/repos?type=owner&sort=pushed", limit=limit)
            self.list_sources["user"] = len(more)
            if not self.disabled_reason and len(out) + len(more) < self.SHORT_LISTING * 2:
                q = urllib.parse.quote(f"org:{org} fork:true")
                found = self.paginate(f"/search/repositories?q={q}&sort=updated",
                                      limit=min(limit, 1000), key="items")
                self.list_sources["search"] = len(found)
                more = more + found
            added = 0
            for r in more:
                if isinstance(r, dict) and r.get("full_name") and r["full_name"] not in seen \
                        and r["full_name"].split("/")[0].lower() == org.lower():
                    seen.add(r["full_name"])
                    out.append(r)
                    added += 1
            if added:
                log(f"org {org}: org listing gave {self.list_sources['org']} repos; "
                    f"{added} more found through the other listings")
            if out:
                status = 200
        self.last_status = status
        return out[:limit]

    def user_exists(self, login: str) -> bool | None:
        """True/False, or None if unknown (API trouble)."""
        self.last_status = 0
        d = self.get(f"/users/{urllib.parse.quote(login)}")
        if d is not None:
            return True
        return False if self.last_status == 404 else None

    def repo(self, full: str):
        return self.get(f"/repos/{full}")

    def workflow_files(self, full: str):
        items = self.get(f"/repos/{full}/contents/.github/workflows")
        if not isinstance(items, list):
            return []
        return [i for i in items if i.get("type") == "file"
                and i.get("name", "").endswith((".yml", ".yaml"))]

    def file_text(self, full: str, path: str, ref: str | None = None) -> str | None:
        q = f"?ref={urllib.parse.quote(ref)}" if ref else ""
        d = self.get(f"/repos/{full}/contents/{urllib.parse.quote(path)}{q}")
        if not isinstance(d, dict) or d.get("encoding") != "base64":
            return None
        try:
            return base64.b64decode(d["content"]).decode("utf-8", errors="replace")
        except Exception:
            return None

    def workflow_runs(self, full: str, workflow_file: str, limit: int = 60):
        import urllib.parse as _u
        return self.paginate(f"/repos/{full}/actions/workflows/{_u.quote(workflow_file)}/runs?per_page=100",
                             limit=limit, key="workflow_runs")

    def search_commits(self, q: str, limit: int = 50):
        return self.paginate(f"/search/commits?q={urllib.parse.quote(q)}&sort=committer-date",
                             limit=limit, key="items")

    def search_code(self, q: str, limit: int = 30):
        return self.paginate(f"/search/code?q={urllib.parse.quote(q)}", limit=limit, key="items")

    def search_issues(self, q: str, limit: int = 20):
        return self.paginate(f"/search/issues?q={urllib.parse.quote(q)}", limit=limit, key="items")

    def commit(self, full: str, sha: str):
        return self.get(f"/repos/{full}/commits/{sha}")

    def repo_advisories(self, full: str):
        """List of advisories, or None when the lookup failed (so callers never read "none found")."""
        d = self.get(f"/repos/{full}/security-advisories?state=published&per_page=50")
        if isinstance(d, list):
            return d
        return [] if self.last_status == 404 else None

    # ---------- writes (own repo only) ----------
    def dispatch_workflow(self, full: str, workflow_file: str, ref: str, inputs: dict):
        return self._req("POST", f"/repos/{full}/actions/workflows/{workflow_file}/dispatches",
                         body={"ref": ref, "inputs": inputs})[0]

    def create_issue(self, full: str, title: str, body: str, labels: list[str]):
        return self._req("POST", f"/repos/{full}/issues",
                         body={"title": title, "body": body, "labels": labels})[0]

    def ensure_label(self, full: str, name: str, color: str):
        if self.get(f"/repos/{full}/labels/{urllib.parse.quote(name)}") is None:
            self._req("POST", f"/repos/{full}/labels", body={"name": name, "color": color})

    def labeled_issues(self, full: str, label: str):
        return self.paginate(f"/repos/{full}/issues?state=all&labels={urllib.parse.quote(label)}",
                             limit=500)
