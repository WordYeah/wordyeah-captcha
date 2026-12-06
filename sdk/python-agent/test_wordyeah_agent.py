from __future__ import annotations

import base64
import hashlib
import hmac
import http.server
import json
import os
import secrets
import sys
import threading
import time
import unittest
import urllib.parse
from typing import Any, Dict, List

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from wordyeah_agent import (  # noqa: E402
    HEADER_AGENT_PASS,
    HEADER_CAPTCHA_TOKEN,
    PROBLEM_TYPE_POW_REQUIRED,
    WordYeahAgentClient,
    build_rfc9421_signature_base,
    sign_rfc9421_request,
    solve_wordyeah_pow,
    verify_hmac_signature_hex,
)

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _issue_pow_v2(secret: str, sitekey: str, solutions: List[int], submax: int = 350) -> Dict[str, Any]:
    expires = int(time.time()) + 300
    count = len(solutions)
    salt = f"{secrets.token_hex(16)}?expires={expires}&sitekey={sitekey}&count={count}&submax={submax}"
    challenges = [_sha256_hex(f"{salt}:{idx}:{sol}") for idx, sol in enumerate(solutions)]
    sig_msg = f"{salt}|{','.join(challenges)}".encode("utf-8")
    signature = hmac.new(secret.encode("utf-8"), sig_msg, hashlib.sha256).hexdigest()
    return {
        "challenge_id": signature,
        "provider": "wordyeah-pow-v2",
        "expires_at": expires,
        "challenge": {
            "algorithm": "SHA-256",
            "version": 2,
            "salt": salt,
            "count": count,
            "submax": submax,
            "challenges": challenges,
            "signature": signature,
        },
    }


def _issue_altcha(secret: str, sitekey: str, answer: int = 108, maxnumber: int = 400) -> Dict[str, Any]:
    expires = int(time.time()) + 300
    salt = f"{secrets.token_hex(12)}?expires={expires}&sitekey={sitekey}&maxnumber={maxnumber}"
    challenge = _sha256_hex(f"{salt}{answer}")
    signature = hmac.new(secret.encode("utf-8"), challenge.encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "challenge_id": challenge,
        "provider": "altcha-sha256-v1",
        "expires_at": expires,
        "challenge": {
            "algorithm": "SHA-256",
            "challenge": challenge,
            "maxnumber": maxnumber,
            "salt": salt,
            "signature": signature,
        },
    }


class _QuietThreadingServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class WordYeahPythonAgentTests(unittest.TestCase):
    def test_solve_pow_v2_and_hmac_verification(self) -> None:
        secret = "py-hmac-secret-v2"
        expected = [17, 241, 6, 189]
        issued = _issue_pow_v2(secret, "wy_pk_py_v2", expected, submax=300)

        solved = solve_wordyeah_pow(issued)
        self.assertEqual(solved.provider, "wordyeah-pow-v2")
        self.assertGreaterEqual(solved.solve_ms, 0)
        self.assertEqual(solved["token"], solved.token)

        decoded = json.loads(base64.b64decode(solved.token).decode("utf-8"))
        self.assertEqual(decoded["algorithm"], "SHA-256")
        self.assertEqual(decoded["provider"], "wordyeah-pow-v2")
        self.assertEqual(decoded["version"], 2)
        self.assertEqual(decoded["solutions"], expected)
        self.assertTrue(
            verify_hmac_signature_hex(
                secret,
                f"{decoded['salt']}|{','.join(decoded['challenges'])}",
                decoded["signature"],
            )
        )

    def test_solve_altcha_envelope_and_direct(self) -> None:
        secret = "py-hmac-secret-altcha"
        issued = _issue_altcha(secret, "wy_pk_py_altcha", answer=73, maxnumber=250)

        solved = solve_wordyeah_pow(issued)
        self.assertEqual(solved.provider, "altcha-sha256-v1")
        decoded = json.loads(base64.b64decode(solved.token).decode("utf-8"))
        self.assertEqual(decoded["number"], 73)
        self.assertEqual(decoded["challenge"], issued["challenge"]["challenge"])

        direct_solved = solve_wordyeah_pow(issued["challenge"])
        direct_decoded = json.loads(base64.b64decode(direct_solved.token).decode("utf-8"))
        self.assertEqual(direct_decoded["number"], 73)

    def test_rfc9421_signature_base_and_optional_ed25519(self) -> None:
        sig_params, sig_base = build_rfc9421_signature_base(
            method="post",
            url="https://API.Example.com:443/v1/tasks?limit=5",
            key_id="py-agent-k1",
            created=1796522200,
        )
        expected_params = '("@authority" "@method" "@path");created=1796522200;keyid="py-agent-k1";alg="ed25519"'
        expected_base = (
            '"@authority": api.example.com\n'
            '"@method": POST\n'
            '"@path": /v1/tasks\n'
            f'"@signature-params": {expected_params}'
        )
        self.assertEqual(sig_params, expected_params)
        self.assertEqual(sig_base, expected_base)

        if HAS_CRYPTOGRAPHY:
            priv = Ed25519PrivateKey.generate()
            pub = priv.public_key()
            pem = priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            hdrs = sign_rfc9421_request(
                method="POST",
                url="https://API.Example.com:443/v1/tasks?limit=5",
                key_id="py-agent-k1",
                private_key_pem=pem,
                signature_agent="https://agent.wenpai.org",
                created=1796522200,
            )
            self.assertEqual(hdrs["Signature-Input"], f"sig1={expected_params}")
            self.assertEqual(hdrs["Signature-Agent"], '"https://agent.wenpai.org"')
            raw_sig = base64.b64decode(hdrs["Signature"][len("sig1=:") : -1])
            pub.verify(raw_sig, expected_base.encode("utf-8"))

    def test_agent_client_passport_pow_retry_and_loop_guard(self) -> None:
        hmac_secret = "py-http-stub-secret"
        state: Dict[str, Any] = {
            "protected_hits": 0,
            "altcha_hits": 0,
            "loop_hits": 0,
            "issue_hits": 0,
            "last_issue_body": None,
        }
        server_ref: Dict[str, str] = {"base_url": ""}

        priv_pem = None
        pub_key = None
        if HAS_CRYPTOGRAPHY:
            priv = Ed25519PrivateKey.generate()
            pub_key = priv.public_key()
            priv_pem = priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )

        class StubHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _read_body(self) -> bytes:
                length = int(self.headers.get("Content-Length") or "0")
                return self.rfile.read(length) if length > 0 else b""

            def _write_json(self, status: int, obj: Any, content_type: str = "application/json") -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path == "/v1/always-pow":
                    state["loop_hits"] += 1
                    self._write_json(
                        403,
                        {
                            "type": PROBLEM_TYPE_POW_REQUIRED,
                            "title": "PoW Required",
                            "status": 403,
                            "sitekey": "wy_pk_loop",
                            "issue_url": "/v1/public/challenge/issue",
                        },
                        content_type="application/problem+json; charset=utf-8",
                    )
                    return

                if parsed.path == "/v1/altcha-protected":
                    state["altcha_hits"] += 1
                    tok = self.headers.get(HEADER_CAPTCHA_TOKEN)
                    if not tok:
                        self._write_json(
                            403,
                            {
                                "title": "Challenge via issue_url",
                                "status": 403,
                                "sitekey": "wy_pk_altcha_route",
                                "provider": "altcha-sha256-v1",
                                "issue_url": f"{server_ref['base_url']}/v1/public/challenge/issue",
                            },
                            content_type="application/problem+json",
                        )
                        return
                    dec = json.loads(base64.b64decode(tok).decode("utf-8"))
                    if _sha256_hex(f"{dec['salt']}{dec['number']}") != dec["challenge"]:
                        self._write_json(403, {"error": "bad_altcha"})
                        return
                    self._write_json(200, {"ok": True, "mode": "altcha"})
                    return

                self._write_json(404, {"error": "not_found"})

            def do_POST(self) -> None:
                body = self._read_body()
                parsed = urllib.parse.urlsplit(self.path)

                if parsed.path == "/v1/public/challenge/issue":
                    state["issue_hits"] += 1
                    req_json = json.loads(body.decode("utf-8") or "{}")
                    state["last_issue_body"] = req_json
                    prov = req_json.get("provider") or "wordyeah-pow-v2"
                    sk = req_json.get("sitekey") or "wy_pk_default"
                    issued = (
                        _issue_altcha(hmac_secret, sk, answer=52, maxnumber=150)
                        if prov == "altcha-sha256-v1"
                        else _issue_pow_v2(hmac_secret, sk, [14, 99, 132, 7], submax=200)
                    )
                    self._write_json(200, issued)
                    return

                if parsed.path == "/v1/agent/submit":
                    state["protected_hits"] += 1
                    if self.headers.get(HEADER_AGENT_PASS) != "wy_ap_v1.py_claims.py_sig":
                        self._write_json(401, {"error": "missing_passport"})
                        return

                    if pub_key is not None:
                        sig_in = self.headers.get("Signature-Input") or ""
                        sig_hdr = self.headers.get("Signature") or ""
                        if not sig_in.startswith("sig1=") or not sig_hdr.startswith("sig1=:"):
                            self._write_json(401, {"error": "missing_rfc9421"})
                            return
                        sig_params = sig_in[len("sig1=") :]
                        base = (
                            f'"@authority": {self.headers.get("Host", "").lower()}\n'
                            f'"@method": POST\n'
                            f'"@path": {parsed.path}\n'
                            f'"@signature-params": {sig_params}'
                        )
                        raw_sig = base64.b64decode(sig_hdr[len("sig1=:") : -1])
                        pub_key.verify(raw_sig, base.encode("utf-8"))

                    tok = self.headers.get(HEADER_CAPTCHA_TOKEN)
                    if not tok:
                        self._write_json(
                            403,
                            {
                                "type": PROBLEM_TYPE_POW_REQUIRED,
                                "title": "Proof of Work Required",
                                "status": 403,
                                "sitekey": "wy_pk_submit",
                                "action": "agent:submit",
                                "issue_url": f"{server_ref['base_url']}/v1/public/challenge/issue",
                            },
                            content_type="application/problem+json; charset=utf-8",
                        )
                        return

                    dec = json.loads(base64.b64decode(tok).decode("utf-8"))
                    for idx in range(dec["count"]):
                        if _sha256_hex(f"{dec['salt']}:{idx}:{dec['solutions'][idx]}") != dec["challenges"][idx]:
                            self._write_json(403, {"error": "invalid_pow_v2"})
                            return

                    self._write_json(
                        200,
                        {
                            "ok": True,
                            "provider": dec["provider"],
                            "received": json.loads(body.decode("utf-8")),
                        },
                    )
                    return

                self._write_json(404, {"error": "not_found"})

        httpd = _QuietThreadingServer(("127.0.0.1", 0), StubHandler)
        port = httpd.server_address[1]
        server_ref["base_url"] = f"http://127.0.0.1:{port}"
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(httpd.shutdown)
        self.addCleanup(httpd.server_close)

        rfc_cfg = (
            {
                "key_id": "py-agent-k1",
                "private_key_pem": priv_pem,
                "signature_agent": "https://agent.wenpai.org",
            }
            if priv_pem is not None
            else None
        )
        client = WordYeahAgentClient(
            agent_passport="wy_ap_v1.py_claims.py_sig",
            rfc9421=rfc_cfg,
        )

        # 1. Pow v2 + Passport (+ optional RFC 9421) auto-solve & single retry
        res = client.post(
            f"{server_ref['base_url']}/v1/agent/submit",
            json_body={"task": "sync"},
        )
        self.assertEqual(res.status, 200)
        data = res.json()
        self.assertTrue(data["ok"])
        self.assertEqual(data["provider"], "wordyeah-pow-v2")
        self.assertEqual(data["received"], {"task": "sync"})
        self.assertEqual(state["protected_hits"], 2)
        self.assertEqual(state["issue_hits"], 1)
        self.assertEqual(state["last_issue_body"]["action"], "agent:submit")

        # 2. ALTCHA auto-solve via issue_url fallback detection
        alt_res = client.get(f"{server_ref['base_url']}/v1/altcha-protected")
        self.assertEqual(alt_res.status, 200)
        self.assertEqual(alt_res.json()["mode"], "altcha")
        self.assertEqual(state["altcha_hits"], 2)
        self.assertEqual(state["issue_hits"], 2)

        # 3. Never loop infinitely when server continues returning 403 pow-required
        loop_res = client.get(f"{server_ref['base_url']}/v1/always-pow")
        self.assertEqual(loop_res.status, 403)
        self.assertEqual(state["loop_hits"], 2)
        self.assertEqual(state["issue_hits"], 3)


if __name__ == "__main__":
    unittest.main()
