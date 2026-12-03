import base64
import json
import sys
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SDK_ROOT = str(Path(__file__).resolve().parents[1])
if SDK_ROOT not in sys.path:
    sys.path.insert(0, SDK_ROOT)

from wordyeah_captcha import (
    WordYeahVerifier,
    check_honeypot_and_timing,
    looks_like_wordyeah_token,
)

SECRET = "wy_py_secret_sensitive_555"


class _MockHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8")

        if self.path == "/v1/siteverify":
            form = urllib.parse.parse_qs(raw)
            token = form.get("response", [""])[0]
            if token == "valid-token":
                self._send_json(
                    200,
                    {
                        "success": True,
                        "challenge_ts": "2026-12-03T08:00:00Z",
                        "hostname": "captcha.example.com",
                        "sitekey": form.get("sitekey", ["sk_demo"])[0],
                        "score": 0.91,
                        "difficulty": 4,
                        "provider": "altcha-sha256-v1",
                        "error-codes": [],
                    },
                )
                return
            if token == "reject-token":
                self._send_json(
                    200,
                    {
                        "success": False,
                        "error-codes": ["timeout-or-duplicate"],
                        "reason": f"duplicate token for {form.get('secret', [''])[0]}",
                    },
                )
                return
            if token == "slow-token":
                time.sleep(0.35)
                self._send_json(200, {"success": True})
                return
            if token == "server-503":
                self._send_json(503, {"error": "unavailable"})
                return
            self._send_json(403, {"success": False, "error-codes": ["invalid-input-secret"]})
            return

        if self.path == "/v1/public/challenge/verify":
            data = json.loads(raw or "{}")
            if data.get("token") == "wy_py_json_ok":
                self._send_json(
                    200,
                    {
                        "success": True,
                        "verified": True,
                        "challenge_ts": "2026-12-03T08:01:00Z",
                        "hostname": "captcha.example.com",
                        "sitekey": "sk_json",
                        "difficulty": 5,
                        "provider": "cap-sha256-v1",
                        "error-codes": [],
                    },
                )
                return
            self._send_json(200, {"success": False, "error-codes": ["invalid-solution"]})
            return

        if self.path == "/turnstile/siteverify":
            form = urllib.parse.parse_qs(raw)
            ok = form.get("response", [""])[0] == "0.ts-token"
            self._send_json(
                200,
                {
                    "success": ok,
                    "hostname": "captcha.example.com",
                    "challenge_ts": "2026-12-03T08:02:00Z",
                    "error-codes": [] if ok else ["invalid-input-response"],
                },
            )
            return

        self._send_json(404, {"error": "not-found"})

    def _send_json(self, status: int, payload: dict) -> None:
        encoded = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        try:
            self.wfile.write(encoded)
        except BrokenPipeError:
            pass


class TestWordYeahVerifier(unittest.TestCase):
    server: ThreadingHTTPServer
    thread: threading.Thread
    base_url: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
        port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_siteverify_success(self) -> None:
        verifier = WordYeahVerifier(self.base_url, SECRET, sitekey="sk_demo")
        res = verifier.verify("valid-token", "203.0.113.10")
        self.assertTrue(res.success)
        self.assertFalse(res.degraded)
        self.assertEqual(res.error_codes, [])
        self.assertEqual(res.challenge_ts, "2026-12-03T08:00:00Z")
        self.assertEqual(res.hostname, "captcha.example.com")
        self.assertEqual(res.sitekey, "sk_demo")
        self.assertEqual(res.score, 0.91)
        self.assertEqual(res.difficulty, 4)

    def test_challenge_verify_json(self) -> None:
        verifier = WordYeahVerifier(f"{self.base_url}/v1/public/challenge/verify", SECRET, sitekey="sk_json")
        res = verifier.verify("wy_py_json_ok", "203.0.113.11")
        self.assertTrue(res.success)
        self.assertEqual(res.difficulty, 5)
        self.assertEqual(res.provider, "cap-sha256-v1")

    def test_explicit_rejection_never_fails_open_and_redacts_secret(self) -> None:
        verifier = WordYeahVerifier(self.base_url, SECRET, fail_open=True)
        res = verifier.verify("reject-token")
        self.assertFalse(res.success)
        self.assertFalse(res.degraded)
        self.assertEqual(res.error_codes, ["timeout-or-duplicate"])
        self.assertNotIn(SECRET, json.dumps(res.to_dict()))
        self.assertNotIn(SECRET, repr(verifier))

        res_403 = verifier.verify("bad-secret")
        self.assertFalse(res_403.success)
        self.assertFalse(res_403.degraded)

    def test_5xx_and_timeout_fail_open_vs_closed(self) -> None:
        closed = WordYeahVerifier(self.base_url, SECRET, timeout_ms=100, fail_open=False)
        opened = WordYeahVerifier(self.base_url, SECRET, timeout_ms=100, fail_open=True)

        r503_closed = closed.verify("server-503")
        self.assertFalse(r503_closed.success)
        self.assertFalse(r503_closed.degraded)
        self.assertEqual(r503_closed.error_codes, ["http-5xx"])

        r503_open = opened.verify("server-503")
        self.assertTrue(r503_open.success)
        self.assertTrue(r503_open.degraded)
        self.assertEqual(r503_open.error_codes, ["http-5xx"])

        r_to_closed = closed.verify("slow-token")
        self.assertFalse(r_to_closed.success)
        self.assertFalse(r_to_closed.degraded)
        self.assertEqual(r_to_closed.error_codes, ["timeout"])

        r_to_open = opened.verify("slow-token")
        self.assertTrue(r_to_open.success)
        self.assertTrue(r_to_open.degraded)
        self.assertEqual(r_to_open.error_codes, ["timeout"])

    def test_dual_mode_turnstile_or_wordyeah(self) -> None:
        verifier = WordYeahVerifier(f"{self.base_url}/v1/public/challenge/verify", SECRET)
        ts_res = verifier.verify_turnstile_or_wordyeah(
            "0.ts-token",
            "203.0.113.12",
            turnstile_secret="ts_secret_123",
            turnstile_endpoint=f"{self.base_url}/turnstile/siteverify",
        )
        self.assertTrue(ts_res.success)
        self.assertEqual(ts_res.provider, "turnstile")

        wy_res = verifier.verify_turnstile_or_wordyeah(
            "wy_py_json_ok",
            "203.0.113.12",
            turnstile_secret="ts_secret_123",
            turnstile_endpoint=f"{self.base_url}/turnstile/siteverify",
        )
        self.assertTrue(wy_res.success)
        self.assertEqual(wy_res.provider, "cap-sha256-v1")
        b64_tok = base64.b64encode(b'{"signature":"abc"}').decode("ascii")
        self.assertTrue(looks_like_wordyeah_token(b64_tok))

    def test_l1_honeypot_and_timing(self) -> None:
        self.assertEqual(check_honeypot_and_timing("", 1000, 800, 2000).ok, True)
        self.assertEqual(check_honeypot_and_timing("spam", 1000, 800, 2000).reason, "honeypot-filled")
        self.assertEqual(check_honeypot_and_timing("", 1500, 800, 2000).reason, "submitted-too-fast")
        self.assertEqual(check_honeypot_and_timing("", 2500, 800, 2000).reason, "clock-skew")


if __name__ == "__main__":
    unittest.main()
