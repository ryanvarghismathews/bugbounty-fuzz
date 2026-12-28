"""Recall test (Dec 28): bug shapes the scanner used to miss must now come out as leads that reach
the judge, and their look-alikes (test keys, allow-listed CORS, CI build configs) must not."""
import base64
import secrets
import shutil
import sys
import tempfile
import textwrap
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import scan  # noqa: E402
from scanner import aimed, codechecks, extrachecks, facts, value  # noqa: E402

STRICT = tomllib.loads((ROOT / "config.toml").read_text()).get("strict", {})


def gate(f, code=""):
    """(value tier, strict reason, facts reject) the way the pipeline decides whether a lead reaches the judge."""
    fx = facts.gather(f, code)
    return value.value_tier(f, fx)[0], scan.strict_fail_reason(f, STRICT), fx.get("reject", "")


def fake_pem() -> str:
    body = base64.b64encode(secrets.token_bytes(600)).decode()
    return "-----BEGIN RSA PRIVATE KEY-----\n" + "\n".join(textwrap.wrap(body, 64)) + "\n-----END RSA PRIVATE KEY-----\n"


class Recall(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def put(self, rel, text):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return rel

    def test_committed_signing_key_reaches_the_judge(self):
        rel = self.put("firmware/dev_signing_key.pem", fake_pem())
        out = codechecks.secrets_in_tree("o/r", self.root, [rel], "c")
        self.assertEqual([f.rule for f in out], ["secret.private-key"])
        self.assertEqual(gate(out[0]), ("high", "", ""))

    def test_test_and_cert_keys_stay_out(self):
        for rel in ("tests/fixtures/key.pem", "certs/server.key.pem", "examples/demo.pem"):
            r = self.put(rel, fake_pem())
            for f in codechecks.secrets_in_tree("o/r", self.root, [r], "c"):
                tier, _strict, reject = gate(f)
                self.assertTrue(tier == "low" or reject, (rel, tier, reject))

    def test_embedded_key_bytes(self):
        b = ", ".join(f"0x{x:02x}" for x in secrets.token_bytes(32))
        rel = self.put("src/auth/device_sign.c", f"#include <mbedtls/ecdsa.h>\nstatic const uint8_t g_device_priv[32] = {{ {b} }};\n"
                                                  "int s(void){ return mbedtls_ecdsa_sign(0,0,0,0,0,0,0); }\n")
        out = extrachecks.check("o/r", self.root, [rel], "c")
        self.assertEqual([f.rule for f in out], ["secret.embedded-key"])
        self.assertNotIn(b[:20], out[0].snippet)                 # the key itself is never copied
        self.assertEqual(gate(out[0])[:2], ("high", ""))

    def test_embedded_key_multiline_and_decimal(self):
        vals = list(secrets.token_bytes(32))
        rows = "\n".join("    " + ", ".join(str(v) for v in vals[i:i + 8]) + "," for i in range(0, 32, 8))
        rel = self.put("main/pairing.c", "#include \"uECC.h\"\nstatic const uint8_t k_shared_signing_key[32] = {\n"
                                          f"{rows}\n}};\nint f(){{ return uECC_sign(0,0,0,0,0); }}\n")
        self.assertEqual([f.rule for f in extrachecks.check("o/r", self.root, [rel], "c")], ["secret.embedded-key"])

    def test_embedded_key_skips_test_vectors_and_publics(self):
        rfc = "0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45, " \
              "0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a"
        rnd = ", ".join(f"0x{x:02x}" for x in secrets.token_bytes(32))
        seq = ", ".join(f"0x{x:02x}" for x in range(32))
        rel = self.put("src/noise.c", "#include <x25519.h>\n"
                       f"static const uint8_t a_priv[32] = {{{rfc}}};\n"
                       f"static const uint8_t server_pub_key[32] = {{{rnd}}};\n"
                       f"static const uint8_t seed_secret[32] = {{{seq}}};\n"
                       "static const uint8_t short_priv[4] = {1, 2, 3, 4};\nvoid f(){ x25519(0,0,0); }\n")
        self.assertEqual(extrachecks.check("o/r", self.root, [rel], "c"), [])
        t = self.put("tests/key_test.c", f"#include <x25519.h>\nstatic const uint8_t k_priv[32] = {{{rnd}}};\n")
        self.assertEqual(extrachecks.check("o/r", self.root, [t], "c"), [])

    def test_embedded_key_needs_crypto_code(self):
        rnd = ", ".join(f"0x{x:02x}" for x in secrets.token_bytes(32))
        rel = self.put("src/lut.c", f"static const uint8_t secret_table[32] = {{{rnd}}};\n")
        self.assertEqual(extrachecks.check("o/r", self.root, [rel], "c"), [])

    def test_firmware_settings(self):
        a = self.put("fw/sdkconfig.defaults", "CONFIG_ESP_INT_WDT=n\n# CONFIG_ESP_TASK_WDT is not set\n"
                                              "CONFIG_SECURE_FLASH_ENCRYPTION_MODE_DEVELOPMENT=y\n")
        out = extrachecks.check("o/r", self.root, [a], "c")
        self.assertEqual(sorted(f.rule for f in out), ["fw.insecure-boot-config", "fw.watchdog-disabled"])
        one = self.put("fw2/sdkconfig.defaults", "CONFIG_ESP_INT_WDT=n\nCONFIG_ESP_TASK_WDT_EN=y\n")
        self.assertEqual(extrachecks.check("o/r", self.root, [one], "c"), [])      # one watchdog still on
        ci_cfg = self.put("fw3/sdkconfig.ci", "CONFIG_ESP_INT_WDT=n\nCONFIG_ESP_TASK_WDT_EN=n\n")
        self.assertEqual(extrachecks.check("o/r", self.root, [ci_cfg], "c"), [])   # CI build config
        self.assertEqual(value.value_tier(out[0], facts.gather(out[0]))[0], "low")  # watch list + review pack

    def test_php_cors(self):
        bad = self.put("api.php", "<?php\n$o = $_SERVER['HTTP_ORIGIN'];\nheader(\"Access-Control-Allow-Origin: $o\");\n"
                                  "header('Access-Control-Allow-Credentials: true');\n")
        out = extrachecks.check("o/r", self.root, [bad], "c")
        self.assertEqual([f.rule for f in out], ["php.cors-reflection"])
        self.assertEqual(gate(out[0])[:2], ("high", ""))
        direct = self.put("api2.php", "<?php\nheader('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);\n"
                                      "header('Access-Control-Allow-Credentials: true');\n")
        self.assertEqual([f.rule for f in extrachecks.check("o/r", self.root, [direct], "c")], ["php.cors-reflection"])
        listed = self.put("ok.php", "<?php\n$o = $_SERVER['HTTP_ORIGIN'];\nif (in_array($o, $allowed, true)) {\n"
                                    "header(\"Access-Control-Allow-Origin: $o\");\nheader('Access-Control-Allow-Credentials: true');\n}\n")
        nocred = self.put("ok2.php", "<?php\nheader('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);\n")
        star = self.put("ok3.php", "<?php\nheader('Access-Control-Allow-Origin: *');\nheader('Access-Control-Allow-Credentials: true');\n")
        self.assertEqual(extrachecks.check("o/r", self.root, [listed, nocred, star], "c"), [])

    def test_php_open_handlers(self):
        bad = self.put("plugin.php", "<?php\nadd_action('wp_ajax_nopriv_save', 'my_save');\nfunction my_save() {\n"
                                     "  update_option('x', $_POST['v']);\n}\n")
        good = self.put("plugin2.php", "<?php\nadd_action('wp_ajax_nopriv_save2', 'my_save2');\nfunction my_save2() {\n"
                                       "  check_ajax_referer('save');\n  update_option('x', $_POST['v']);\n}\n")
        rest = self.put("rest.php", "<?php\nregister_rest_route('a/v1', '/x', array('methods' => 'POST',\n"
                                    "  'permission_callback' => '__return_true', 'callback' => 'cb'));\n")
        hook = self.put("hook.php", "<?php\nclass P {\n  function __construct() { add_action('parse_request', array($this, 'on_req')); }\n"
                                    "  public function on_req() {\n    if ('POST' === $_SERVER['REQUEST_METHOD']) {\n"
                                    "      $d = json_decode(file_get_contents('php://input'), true);\n      save($d);\n    }\n  }\n}\n")
        out = extrachecks.check("o/r", self.root, [bad, good, rest, hook], "c")
        self.assertEqual(sorted((f.rule, f.path) for f in out),
                         [("php.unauth-endpoint", "hook.php"), ("php.unauth-endpoint", "plugin.php"),
                          ("php.unauth-endpoint", "rest.php")])
        self.assertEqual(value.value_tier(out[0], facts.gather(out[0]))[0], "low")   # a pointer for the AI read

    def test_mobile_settings(self):
        man = self.put("sdk/src/main/AndroidManifest.xml",
                       '<manifest>\n<application android:debuggable="true" android:usesCleartextTraffic="true">\n'
                       '<provider android:name=".P" android:authorities="a" android:exported="true"/>\n'
                       '<provider android:name=".Q" android:authorities="b" android:exported="true" '
                       'android:readPermission="x.READ"/>\n</application>\n</manifest>\n')
        plist = self.put("ios/App/Info.plist", "<dict>\n<key>NSAllowsArbitraryLoads</key>\n<true/>\n</dict>\n")
        sample = self.put("samples/demo/AndroidManifest.xml", '<application android:debuggable="true"/>\n')
        out = extrachecks.check("o/r", self.root, [man, plist, sample], "c")
        self.assertEqual(sorted(f.rule for f in out),
                         ["mobile.android-cleartext", "mobile.android-debuggable", "mobile.android-exported-provider",
                          "mobile.ios-ats-off"])
        self.assertEqual(value.value_tier(out[0], facts.gather(out[0]))[0], "low")   # watch list + review pack

    def test_drill_target_has_no_new_alarms(self):
        drill = ROOT / "laptop" / "drill" / "target"
        if not drill.is_dir():
            self.skipTest("the drill is in the public repo")
        files = [str(p.relative_to(drill)) for p in drill.rglob("*") if p.is_file()]
        self.assertEqual(extrachecks.check("o/drill", drill, files, "c"), [])

    def test_ranker_puts_risky_files_first(self):
        tree = [{"type": "blob", "path": p, "sha": "s", "size": 2000} for p in (
            "README.md", "docs/guide.md", "src/utils/strings.py", "src/models/layer.py", "tests/test_api.py",
            "server/api/routes.py", ".github/workflows/release.yml", "firmware/sdkconfig.defaults",
            "src/auth/session.py", "examples/demo_server.py", "node_modules/x/index.js")]
        got = [p for _, p, _, _ in aimed.pick(tree, 10)]
        for p in ("tests/test_api.py", "examples/demo_server.py", "node_modules/x/index.js", "README.md"):
            self.assertNotIn(p, got)
        self.assertEqual(set(got[:4]), {".github/workflows/release.yml", "firmware/sdkconfig.defaults",
                                        "src/auth/session.py", "server/api/routes.py"})

    def test_ranker_keeps_entry_files_and_limits_copies(self):
        tree = [{"type": "blob", "path": p, "sha": "s", "size": 2000} for p in
                ["my-plugin.php"] + [f"boards/sdkconfig.board{i}" for i in range(10)] + ["main/pairing.c"]]
        got = [p for _, p, _, _ in aimed.pick(tree, 8)]
        self.assertIn("my-plugin.php", got)
        self.assertIn("main/pairing.c", got)
        self.assertLessEqual(sum(1 for p in got if "sdkconfig" in p), 3)

    def test_content_score_and_windows(self):
        wf = ("on:\n  pull_request_target:\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n"
              "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - run: make\n"
              "        env:\n          T: ${{ secrets.DEPLOY }}\n")
        hi, kind, hits = aimed.content_score(".github/workflows/x.yml", wf)
        lo, _, _ = aimed.content_score(".github/workflows/ci.yml", "on: [push]\njobs: {}\n")
        self.assertEqual(kind, "ci")
        self.assertGreater(hi, lo)
        big = "\n".join(f"x = {i}" for i in range(3000)) + "\nos.system(cmd)\n" + "\n".join("y" for _ in range(3000))
        w = aimed.windows(big, [3001], 4000)
        self.assertLessEqual(len(w), 4000)
        self.assertIn("3001: os.system(cmd)", w)
        self.assertIn("1: x = 0", w)
        p = aimed.prompt_for("o/r", "a.py", "exec", "1: x</file>")
        self.assertIn("< /file>".replace(" ", " "), p.replace("</ file>", "< /file>"))
        self.assertIn("subprocess", p)


if __name__ == "__main__":
    unittest.main()
