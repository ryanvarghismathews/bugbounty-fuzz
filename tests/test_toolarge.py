"""Groq's free tier refuses a prompt over its per-minute token limit with HTTP 413. The deep read
now cuts the middle of the file once and retries instead of skipping the lead; and drop archives
are unpacked with Python's safe 'data' filter (no links, no paths outside the folder)."""
import io
import json
import subprocess
import tarfile
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from tests import helpers as H
from tests.test_budget import VERDICT, _reader, _resp
from scanner import deepread, import_drops

MSG413 = ("Request too large for model `openai/gpt-oss-120b` in organization `org_x` service tier "
          "`on_demand` on tokens per minute (TPM): Limit 8000, Requested 15234, please reduce your "
          "message size and try again.")


def _err(code, msg):
    body = json.dumps({"error": {"message": msg}}).encode()
    return urllib.error.HTTPError("https://example.invalid/v1", code, "x", {}, io.BytesIO(body))


class Shrink(unittest.TestCase):
    def test_uses_groq_numbers(self):
        u = "A" * 30000
        out = deepread.shrink_to_fit(u, MSG413.lower())
        self.assertLess(len(out), 12000)
        self.assertGreater(len(out), 8000)
        self.assertIn("characters cut to fit", out)

    def test_halves_without_numbers(self):
        out = deepread.shrink_to_fit("B" * 30000, "")
        self.assertTrue(14000 < len(out) < 16000)

    def test_keeps_start_and_end(self):
        u = "START" + "x" * 30000 + "QUESTION?"
        out = deepread.shrink_to_fit(u, "")
        self.assertTrue(out.startswith("START"))
        self.assertTrue(out.endswith("QUESTION?"))

    def test_too_small_to_cut(self):
        self.assertEqual(deepread.shrink_to_fit("x" * 3000, ""), "")

    def test_odd_numbers_stay_in_range(self):
        out = deepread.shrink_to_fit("y" * 50000, "limit 100, requested 999999")
        self.assertGreaterEqual(len(out), 5000)        # never below 10%
        out2 = deepread.shrink_to_fit("y" * 50000, "limit 999999, requested 10")
        self.assertLess(len(out2), 50000)              # never above 90%


class Retry413(unittest.TestCase):
    def test_413_then_success_returns_verdict(self):
        dr = _reader({})
        calls = []

        def fake(req, timeout=30):
            calls.append(len(json.loads(req.data)["messages"][1]["content"]))
            if len(calls) == 1:
                raise _err(413, MSG413)
            return _resp(VERDICT)

        with mock.patch("urllib.request.urlopen", side_effect=fake):
            out = dr._call(dr.active[0], "Z" * 40000)
        self.assertIsNotNone(out)
        self.assertEqual(len(calls), 2)
        self.assertLess(calls[1], calls[0])
        self.assertFalse(dr.active[0].exhausted)

    def test_413_twice_skips_file_and_keeps_provider(self):
        dr = _reader({})
        n = []

        def fake(req, timeout=30):
            n.append(1)
            raise _err(413, MSG413)

        with mock.patch("urllib.request.urlopen", side_effect=fake):
            out = dr._call(dr.active[0], "Z" * 40000)
        self.assertIsNone(out)
        self.assertEqual(len(n), 2)                     # one retry only, no loop
        self.assertFalse(dr.active[0].exhausted)

    def test_400_not_retried(self):
        dr = _reader({})
        n = []

        def fake(req, timeout=30):
            n.append(1)
            raise _err(400, "bad request")

        with mock.patch("urllib.request.urlopen", side_effect=fake):
            self.assertIsNone(dr._call(dr.active[0], "Z" * 40000))
        self.assertEqual(len(n), 1)

    def test_small_413_not_retried(self):
        dr = _reader({})
        n = []

        def fake(req, timeout=30):
            n.append(1)
            raise _err(413, MSG413)

        with mock.patch("urllib.request.urlopen", side_effect=fake):
            self.assertIsNone(dr._call(dr.active[0], "Z" * 2500))
        self.assertEqual(len(n), 1)

    def test_judge_survives_413(self):
        dr = _reader({})
        seq = [_err(413, MSG413), _resp(VERDICT)]

        def fake(req, timeout=30):
            x = seq.pop(0)
            if isinstance(x, Exception):
                raise x
            return x

        with mock.patch("urllib.request.urlopen", side_effect=fake):
            v = dr.judge(H.F(), "code\n" * 9000, {"checks": {"fork_can_trigger": True}})
        self.assertIsNotNone(v)


class SafeUntar(unittest.TestCase):
    def _drop(self, d: Path, build):
        tgz = d / "x.tar.gz"
        with tarfile.open(tgz, "w:gz") as t:
            build(t)
        drop = d / "x.age"
        drop.write_bytes(b"enc")
        return tgz, drop

    def _decrypt(self, d, tgz, drop):
        def fake_run(cmd, **kw):
            out = Path(cmd[cmd.index("-o") + 1])
            out.write_bytes(tgz.read_bytes())
            return subprocess.CompletedProcess(cmd, 0, "", "")
        key = d / "k"
        key.write_text("AGE-SECRET-KEY-x")
        dest = d / "out"
        dest.mkdir()
        with mock.patch("subprocess.run", side_effect=fake_run):
            ok = import_drops.decrypt(drop, key, dest)
        return ok, dest

    def test_symlink_out_of_folder_refused(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)

            def build(t):
                ti = tarfile.TarInfo("evil")
                ti.type = tarfile.SYMTYPE
                ti.linkname = "/etc/passwd"
                t.addfile(ti)
            tgz, drop = self._drop(d, build)
            ok, dest = self._decrypt(d, tgz, drop)       # must not raise
            self.assertFalse(ok)
            self.assertFalse((dest / "evil").is_symlink())

    def test_normal_drop_unpacks(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)

            def build(t):
                data = b'{"a": 1}'
                ti = tarfile.TarInfo("f/finding.json")
                ti.size = len(data)
                t.addfile(ti, io.BytesIO(data))
            tgz, drop = self._drop(d, build)
            ok, dest = self._decrypt(d, tgz, drop)
            self.assertTrue(ok)
            self.assertEqual(json.loads((dest / "f/finding.json").read_text()), {"a": 1})


if __name__ == "__main__":
    unittest.main()
