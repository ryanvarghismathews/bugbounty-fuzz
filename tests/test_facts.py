"""Upgrade 1: facts before the judge."""
import unittest

from tests import helpers as H
from scanner import facts


class CIFacts(unittest.TestCase):
    def test_pwn_request_kept(self):
        f = H.wf_finding(H.PWN_REQUEST, "npm install", "ci.pwn-request", {"loot": ["secrets: NPM_TOKEN"]})
        fx = facts.gather(f, H.PWN_REQUEST)
        c = fx["checks"]
        self.assertEqual(fx["kind"], "ci")
        self.assertTrue(c["fork_can_trigger"])
        self.assertTrue(c["attacker_code_executes"])
        self.assertTrue(c["secrets_or_write_token"])
        self.assertEqual(fx["reject"], "")

    def test_guarded_job_rejected(self):
        f = H.wf_finding(H.PWN_GUARDED, "npm install", "ci.pwn-request")
        fx = facts.gather(f, H.PWN_GUARDED)
        self.assertTrue(fx["checks"]["job_guard"])
        self.assertIn("guarded", fx["reject"])

    def test_environment_gate_rejected(self):
        f = H.wf_finding(H.PWN_ENV_GATED, "make test", "ci.pwn-request")
        self.assertIn("approval-gated", facts.gather(f, H.PWN_ENV_GATED)["reject"])

    def test_insider_only_triggers_rejected(self):
        f = H.wf_finding(H.PUSH_ONLY, "git clone", "ci.token-in-git-url")
        fx = facts.gather(f, H.PUSH_ONLY)
        self.assertFalse(fx["checks"]["fork_can_trigger"])
        self.assertIn("outsiders cannot trigger", fx["reject"])

    def test_known_fp_token_inline_workflow_run_unknown_upstream(self):
        # shape of the llama-stack / llama-api FPs: upstream unknown, push inline, no attacker exec
        f = H.wf_finding(H.TOKEN_INLINE_WR, "git push", "ci.token-in-git-url",
                         {"triggers": ["workflow_run"], "loot": ["secrets: RELEASE_PAT"]})
        fx = facts.gather(f, H.TOKEN_INLINE_WR)
        c = fx["checks"]
        self.assertIsNone(c["fork_can_trigger"])
        self.assertIs(c["token_persisted"], False)
        self.assertEqual(c["token_use"], "passed inline to one git command")
        self.assertIn("passed inline", fx["reject"])

    def test_workflow_run_resolved_from_pr_upstream(self):
        f = H.wf_finding(H.TOKEN_INLINE_WR, "git push", "ci.token-in-git-url", {"outsider_exec": True})
        fx = facts.gather(f, H.TOKEN_INLINE_WR, {".github/workflows/u.yml": H.UPSTREAM_PR})
        self.assertTrue(fx["checks"]["fork_can_trigger"])
        # attacker exec + privileged -> not rejected even though inline
        self.assertEqual(fx["reject"], "")

    def test_workflow_run_resolved_from_schedule_upstream(self):
        f = H.wf_finding(H.TOKEN_INLINE_WR, "git push", "ci.token-in-git-url", {"outsider_exec": True})
        fx = facts.gather(f, H.TOKEN_INLINE_WR, {".github/workflows/u.yml": H.UPSTREAM_SCHEDULE})
        self.assertIs(fx["checks"]["fork_can_trigger"], False)
        self.assertIn("outsiders cannot trigger", fx["reject"])

    def test_token_persisted_with_fork_code_kept(self):
        f = H.wf_finding(H.TOKEN_PERSISTED_PRT, "set-url", "ci.token-in-git-url",
                         {"outsider_exec": True, "loot": ["secrets: BOT_PAT"]})
        fx = facts.gather(f, H.TOKEN_PERSISTED_PRT)
        self.assertIs(fx["checks"]["token_persisted"], True)
        self.assertEqual(fx["reject"], "")

    def test_expression_injection_privileged_kept(self):
        f = H.wf_finding(H.EXPR_PRIV, "comment.body", "ci.expression-injection",
                         {"context": "github.event.comment.body", "loot": ["secrets: DEPLOY_TOKEN"]})
        self.assertEqual(facts.gather(f, H.EXPR_PRIV)["reject"], "")

    def test_expression_injection_unprivileged_rejected(self):
        f = H.wf_finding(H.EXPR_UNPRIV, "pull_request.title", "ci.expression-injection",
                         {"context": "github.event.pull_request.title"})
        self.assertIn("unprivileged", facts.gather(f, H.EXPR_UNPRIV)["reject"])

    def test_fork_approval_required_rejected(self):
        f = H.wf_finding(H.PWN_REQUEST, "npm install", "ci.pwn-request",
                         {"fork_approval": {"verdict": "approval-required"}})
        self.assertIn("approval", facts.gather(f, H.PWN_REQUEST)["reject"])

    def test_unparseable_yaml_never_rejects(self):
        f = H.F(rule="ci.pwn-request", line=1, snippet="    1: x")
        fx = facts.gather(f, H.NOT_YAML)
        self.assertFalse(fx["checks"]["parsed"])
        self.assertEqual(fx["reject"], "")

    def test_empty_code_never_rejects(self):
        fx = facts.gather(H.F(rule="ci.pwn-request"), "")
        self.assertEqual(fx["reject"], "")


class DepFacts(unittest.TestCase):
    def dep(self, name, reg="PyPI", **ev):
        return H.F(rule="dep.confusion", path="requirements.txt",
                   message=f"`{name}` is a dependency but is not registered",
                   evidence={"registry": reg, "package": name, **ev})

    def test_known_fp_python_stdlib(self):
        fx = facts.gather(self.dep("python"), lookup=lambda r, n: self.fail("must not look up"))
        self.assertTrue(fx["checks"]["stdlib_or_nonpackage"])
        self.assertIn("stdlib", fx["reject"])

    def test_stdlib_module_name(self):
        self.assertIn("stdlib", facts.gather(self.dep("asyncio"))["reject"])

    def test_claimed_now_rejected(self):
        fx = facts.gather(self.dep("acme-internal-tool"), lookup=lambda r, n: True)
        self.assertIs(fx["checks"]["claimed_now"], True)
        self.assertIn("registered", fx["reject"])

    def test_unclaimed_kept(self):
        fx = facts.gather(self.dep("acme-internal-tool", ci_installs_manifest=True),
                          lookup=lambda r, n: False)
        self.assertIs(fx["checks"]["claimed_now"], False)
        self.assertTrue(fx["checks"]["ci_installs_manifest"])
        self.assertEqual(fx["reject"], "")

    def test_lookup_error_is_unknown_not_reject(self):
        def boom(r, n):
            raise OSError("network down")
        fx = facts.gather(self.dep("acme-internal-tool"), lookup=boom)
        self.assertIsNone(fx["checks"]["claimed_now"])
        self.assertEqual(fx["reject"], "")

    def test_defined_in_repo_rejected(self):
        self.assertIn("inside this repo", facts.gather(self.dep("acme-ws", defined_in_repo=True))["reject"])

    def test_npm_scoped_name_valid(self):
        fx = facts.gather(self.dep("@acme/ui", reg="npm"), lookup=lambda r, n: False)
        self.assertEqual(fx["checks"]["registry"], "npm")
        self.assertTrue(fx["checks"]["valid_name"])
        self.assertEqual(fx["reject"], "")

    def test_invalid_name_rejected(self):
        self.assertIn("not a valid", facts.gather(self.dep("bad name!"))["reject"])

    def test_no_name_rejected(self):
        f = H.F(rule="dep.confusion", path="requirements.txt", message="no name here")
        self.assertIn("no package name", facts.gather(f)["reject"])


class SecretFacts(unittest.TestCase):
    def test_test_cert_key_rejected(self):   # fizz test-cert FPs
        f = H.F(rule="secret.private-key", path="fizz/test/certs/key.pem", source="gitleaks",
                line=1, snippet="    1: -----BEGIN PRIVATE KEY-----")
        fx = facts.gather(f)
        self.assertTrue(fx["checks"]["private_key_in_cert_dir"])
        self.assertTrue(fx["reject"])

    def test_placeholder_rejected(self):
        f = H.F(rule="secret.generic-api-key", path="src/config.py", source="gitleaks", line=3,
                snippet='    3: API_KEY = "your_api_key_here"')
        self.assertIn("placeholder", facts.gather(f)["reject"])

    def test_doc_file_rejected(self):
        f = H.F(rule="secret.generic-api-key", path="README.md", source="gitleaks", line=3,
                snippet='    3: token=ab12cd34ef56')
        self.assertIn("documentation", facts.gather(f)["reject"])

    def test_verified_live_never_rejected_even_in_tests(self):
        f = H.F(rule="secret.aws", path="tests/fixtures/creds.py", source="trufflehog",
                bug_class="VERIFIED AWS key", line=1, snippet="    1: AKIA...")
        fx = facts.gather(f)
        self.assertTrue(fx["checks"]["verified_live"])
        self.assertEqual(fx["reject"], "")


class DeserialFacts(unittest.TestCase):
    def test_torch_load_local_file_rejected(self):
        code = "import torch\nm = torch.load(args.ckpt)\n"
        f = H.F(rule="py.unsafe-deserialization", path="tools/train.py", line=2,
                snippet="    2: m = torch.load(args.ckpt)")
        fx = facts.gather(f, code)
        self.assertEqual(fx["checks"]["source"], "local-file")
        self.assertIn("local file", fx["reject"])

    def test_weights_only_rejected(self):
        f = H.F(rule="py.unsafe-deserialization", path="m.py", line=1,
                snippet="    1: torch.load(p, weights_only=True)")
        self.assertIn("weights_only", facts.gather(f, "torch.load(p, weights_only=True)")["reject"])

    def test_cve_2024_50050_shape_kept(self):
        code = ("import zmq\nsock = ctx.socket(zmq.ROUTER)\nsock.bind('tcp://127.0.0.1:0')\n"
                "def loop():\n    obj = sock.recv_pyobj()\n")
        f = H.F(rule="py.unsafe-deserialization", path="llama_stack/parallel_utils.py", line=5,
                snippet="    5:     obj = sock.recv_pyobj()")
        fx = facts.gather(f, code)
        self.assertTrue(fx["checks"]["network_source"])
        # Dec 26, owner's call: only this computer can reach a 127.0.0.1 socket, so it is closed here
        self.assertIn("this computer only", fx["reject"])
        fx = facts.gather(f, code.replace("127.0.0.1", "0.0.0.0"))
        self.assertEqual(fx["reject"], "")              # the same code open to the network still goes on

    def test_test_path_rejected(self):
        f = H.F(rule="py.unsafe-deserialization", path="tests/test_io.py", line=1,
                snippet="    1: pickle.loads(sock.recv())")
        self.assertIn("test", facts.gather(f, "pickle.loads(sock.recv())")["reject"])


class Helpers(unittest.TestCase):
    def test_prompt_block_skips_empty(self):
        s = facts.as_prompt({"checks": {"a": True, "b": None, "c": "", "d": []}})
        self.assertIn("- a: True", s)
        self.assertNotIn("- b", s)
        self.assertEqual(facts.as_prompt({}), "")
        self.assertEqual(facts.as_prompt({"checks": {}}), "")

    def test_context_window_small_workflow_whole(self):
        f = H.F(path=".github/workflows/ci.yml", line=5)
        self.assertEqual(facts.context_window(f, H.PWN_REQUEST, 16000), H.PWN_REQUEST)

    def test_context_window_big_file_trimmed(self):
        code = "\n".join(f"line {i}" for i in range(1, 2001))
        f = H.F(path="src/big.py", line=1000)
        w = facts.context_window(f, code, 16000, around=60)
        self.assertIn("1000: line 1000", w)
        self.assertNotIn("1: line 1\n", w)
        self.assertLessEqual(len(w), 16000)

    def test_context_window_big_workflow_keeps_header(self):
        code = "name: x\non: pull_request_target\n" + "\n".join(f"# {i}" for i in range(3000))
        f = H.F(path=".github/workflows/big.yml", line=2500)
        w = facts.context_window(f, code, 8000)
        self.assertTrue(w.startswith("1: name: x"))
        self.assertIn("2: on: pull_request_target", w)

    def test_other_kind_test_path(self):
        fx = facts.gather(H.F(rule="py.ssrf", path="examples/demo.py"), "")
        self.assertEqual(fx["kind"], "other")
        self.assertIn("test / example", fx["reject"])


if __name__ == "__main__":
    unittest.main()
