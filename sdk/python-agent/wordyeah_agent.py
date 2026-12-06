from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, Mapping, MutableMapping, Optional, Union

HEADER_AGENT_PASS = "X-WordYeah-Agent-Pass"
HEADER_CAPTCHA_TOKEN = "X-WordYeah-Captcha-Token"
PROBLEM_TYPE_POW_REQUIRED = "https://wuyan.org/probs/pow-required"

POW_V2_MAX_COUNT = 16
POW_V2_MAX_SUBMAX = 10_000_000


@dataclass(frozen=True)
class SolvedPoW:
    token: str
    provider: str
    solve_ms: int
    payload: Dict[str, Any]

    @property
    def solveMs(self) -> int:
        return self.solve_ms

    def __getitem__(self, key: str) -> Any:
        if key == "token":
            return self.token
        if key in ("solve_ms", "solveMs"):
            return self.solve_ms
        if key == "provider":
            return self.provider
        if key == "payload":
            return self.payload
        raise KeyError(key)


@dataclass(frozen=True)
class AgentResponse:
    status: int
    headers: Dict[str, str]
    body: bytes
    url: str

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def text(self, encoding: str = "utf-8") -> str:
        return self.body.decode(encoding, errors="replace")

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))


def _sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def _normalize_provider(raw_provider: Any, ch: Mapping[str, Any]) -> str:
    p = str(raw_provider or ch.get("provider") or "").strip().lower()
    if (
        p in ("wordyeah-pow-v2", "pow-v2", "powv2")
        or isinstance(ch.get("challenges"), list)
        or ch.get("version") == 2
    ):
        return "wordyeah-pow-v2"
    if p in ("", "altcha", "altcha-sha256-v1"):
        return "altcha-sha256-v1"
    return p


def _escape_structured_string(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"')


def _format_signature_agent(raw: Optional[str]) -> str:
    s = (raw or "").strip()
    if not s:
        return ""
    if s.startswith('"'):
        return s
    return f'"{_escape_structured_string(s)}"'


def solve_wordyeah_pow(issue_resp: Mapping[str, Any]) -> SolvedPoW:
    """Solve a WordYeah PoW challenge (`wordyeah-pow-v2` or `altcha-sha256-v1`)."""
    if not isinstance(issue_resp, Mapping):
        raise TypeError("issue_resp must be a mapping")

    nested = issue_resp.get("challenge")
    ch: Mapping[str, Any] = nested if isinstance(nested, Mapping) else issue_resp
    provider = _normalize_provider(issue_resp.get("provider"), ch)
    t0 = time.perf_counter()

    if provider == "wordyeah-pow-v2":
        salt = str(ch.get("salt") or "").strip()
        signature = str(ch.get("signature") or "").strip()
        raw_challenges = ch.get("challenges")
        challenges = list(raw_challenges) if isinstance(raw_challenges, list) else []
        count = int(ch["count"]) if ch.get("count") is not None else len(challenges)
        submax = int(ch["submax"]) if ch.get("submax") is not None else 50000

        if (
            not salt
            or not signature
            or count < 1
            or count > POW_V2_MAX_COUNT
            or len(challenges) != count
            or submax < 1
            or submax > POW_V2_MAX_SUBMAX
        ):
            raise ValueError("Invalid wordyeah-pow-v2 challenge parameters")

        solutions = []
        for idx in range(count):
            target = str(challenges[idx] or "").strip().lower()
            if len(target) != 64:
                raise ValueError(f"Invalid wordyeah-pow-v2 digest at index {idx}")
            prefix = f"{salt}:{idx}:".encode("utf-8")
            found = -1
            for n in range(submax + 1):
                if hashlib.sha256(prefix + str(n).encode("ascii")).hexdigest() == target:
                    found = n
                    break
            if found < 0:
                raise RuntimeError(f"Unable to solve wordyeah-pow-v2 sub-puzzle {idx} within submax={submax}")
            solutions.append(found)

        solve_ms = max(0, int(round((time.perf_counter() - t0) * 1000.0)))
        payload: Dict[str, Any] = {
            "algorithm": str(ch.get("algorithm") or "SHA-256"),
            "provider": "wordyeah-pow-v2",
            "version": 2,
            "salt": salt,
            "count": count,
            "submax": submax,
            "challenges": [str(item).strip() for item in challenges],
            "solutions": solutions,
            "signature": signature,
            "solve_ms": solve_ms,
        }
        raw_json = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        token = base64.b64encode(raw_json).decode("ascii")
        return SolvedPoW(token=token, provider="wordyeah-pow-v2", solve_ms=solve_ms, payload=payload)

    if provider == "altcha-sha256-v1":
        salt = str(ch.get("salt") or "")
        challenge_hex = str(ch.get("challenge") or "").strip()
        target = challenge_hex.lower()
        signature = str(ch.get("signature") or "").strip()
        maxnumber = int(ch["maxnumber"]) if ch.get("maxnumber") is not None else 50000

        if not salt or len(target) != 64 or not signature or maxnumber < 0:
            raise ValueError("Invalid altcha-sha256-v1 challenge parameters")

        salt_bytes = salt.encode("utf-8")
        found = -1
        for n in range(maxnumber + 1):
            if hashlib.sha256(salt_bytes + str(n).encode("ascii")).hexdigest() == target:
                found = n
                break
        if found < 0:
            raise RuntimeError(f"Unable to solve altcha-sha256-v1 challenge within maxnumber={maxnumber}")

        solve_ms = max(0, int(round((time.perf_counter() - t0) * 1000.0)))
        payload = {
            "algorithm": str(ch.get("algorithm") or "SHA-256"),
            "challenge": challenge_hex,
            "number": found,
            "salt": salt,
            "signature": signature,
            "took": solve_ms,
            "solve_ms": solve_ms,
        }
        raw_json = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        token = base64.b64encode(raw_json).decode("ascii")
        return SolvedPoW(token=token, provider="altcha-sha256-v1", solve_ms=solve_ms, payload=payload)

    raise ValueError(f"Unsupported WordYeah PoW provider: {provider}")


def build_rfc9421_signature_base(
    method: str,
    url: str,
    key_id: str,
    created: Optional[int] = None,
    expires: Optional[int] = None,
) -> tuple[str, str]:
    """Construct exact RFC 9421 signature params and signature base matching `internal/agentpass`."""
    clean_key_id = str(key_id or "").strip()
    if not clean_key_id:
        raise ValueError("key_id is required")

    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise ValueError("url must include a valid hostname")
    if ":" in hostname and not hostname.startswith("["):
        host_fmt = f"[{hostname}]"
    else:
        host_fmt = hostname

    port = parsed.port
    default_port = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    authority = f"{host_fmt}:{port}" if (port and not default_port) else host_fmt

    upper_method = str(method or "GET").strip().upper()
    if not upper_method:
        raise ValueError("method is required")
    path_comp = parsed.path or "/"

    created_sec = int(created) if created is not None else int(time.time())
    sig_params = f'("@authority" "@method" "@path");created={created_sec}'
    if expires is not None:
        sig_params += f";expires={int(expires)}"
    sig_params += f';keyid="{_escape_structured_string(clean_key_id)}";alg="ed25519"'

    sig_base = (
        f'"@authority": {authority}\n'
        f'"@method": {upper_method}\n'
        f'"@path": {path_comp}\n'
        f'"@signature-params": {sig_params}'
    )
    return sig_params, sig_base


def sign_rfc9421_request(
    method: str,
    url: str,
    key_id: str,
    private_key_pem: Union[str, bytes],
    signature_agent: Optional[str] = None,
    created: Optional[int] = None,
    expires: Optional[int] = None,
) -> Dict[str, str]:
    """Sign an outbound HTTP request with Ed25519 per RFC 9421 (requires optional `cryptography`)."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
    except ImportError as exc:
        raise RuntimeError(
            "RFC 9421 Ed25519 signing in Python requires the optional 'cryptography' package"
        ) from exc

    sig_params, sig_base = build_rfc9421_signature_base(
        method=method,
        url=url,
        key_id=key_id,
        created=created,
        expires=expires,
    )
    pem_bytes = private_key_pem.encode("utf-8") if isinstance(private_key_pem, str) else bytes(private_key_pem)
    priv = load_pem_private_key(pem_bytes, password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise TypeError("private_key_pem must be an Ed25519 private key")

    sig_bytes = priv.sign(sig_base.encode("utf-8"))
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
    headers: Dict[str, str] = {
        "Signature-Input": f"sig1={sig_params}",
        "Signature": f"sig1=:{sig_b64}:",
    }
    formatted_agent = _format_signature_agent(signature_agent)
    if formatted_agent:
        headers["Signature-Agent"] = formatted_agent
    return headers


def verify_hmac_signature_hex(secret: Union[str, bytes], message: Union[str, bytes], signature_hex: str) -> bool:
    """Constant-time HMAC-SHA256 helper using standard library `hmac`."""
    key_bytes = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    msg_bytes = message.encode("utf-8") if isinstance(message, str) else bytes(message)
    expected = hmac.new(key_bytes, msg_bytes, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_hex.strip().lower())


def _is_loopback_url(url: str) -> bool:
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    return host in ("127.0.0.1", "localhost", "::1")


class WordYeahAgentClient:
    """Zero-dependency HTTP client for AI agents supporting Agent Passport, optional RFC 9421,
    and automatic single-retry PoW resolution on RFC 9457 `pow-required` responses.
    """

    def __init__(
        self,
        agent_passport: Optional[Union[str, Callable[[], str]]] = None,
        sitekey: str = "",
        provider: str = "",
        action: str = "",
        issue_url: str = "/v1/public/challenge/issue",
        timeout: float = 10.0,
        auto_solve_pow: bool = True,
        rfc9421: Optional[Mapping[str, Any]] = None,
        opener: Optional[urllib.request.OpenerDirector] = None,
    ) -> None:
        self.agent_passport = agent_passport
        self.sitekey = sitekey
        self.provider = provider
        self.action = action
        self.issue_url = issue_url
        self.timeout = timeout
        self.auto_solve_pow = auto_solve_pow
        self.rfc9421 = dict(rfc9421) if rfc9421 else None
        self._custom_opener = opener
        self._direct_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self._default_opener = urllib.request.build_opener()

    def _select_opener(self, url: str) -> urllib.request.OpenerDirector:
        if self._custom_opener is not None:
            return self._custom_opener
        if _is_loopback_url(url):
            return self._direct_opener
        return self._default_opener

    def _resolve_passport(self) -> str:
        if self.agent_passport is None:
            return ""
        val = self.agent_passport() if callable(self.agent_passport) else self.agent_passport
        return str(val or "").strip()

    def _apply_rfc9421(self, method: str, url: str, hdrs: MutableMapping[str, str]) -> None:
        if not self.rfc9421:
            return
        key_id = self.rfc9421.get("key_id") or self.rfc9421.get("keyId")
        priv_pem = self.rfc9421.get("private_key_pem") or self.rfc9421.get("privateKeyPem")
        sig_agent = self.rfc9421.get("signature_agent") or self.rfc9421.get("signatureAgent")
        if key_id and priv_pem:
            signed = sign_rfc9421_request(
                method=method,
                url=url,
                key_id=str(key_id),
                private_key_pem=priv_pem,
                signature_agent=str(sig_agent) if sig_agent else None,
            )
            hdrs.update(signed)

    def _send_once(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body_bytes: Optional[bytes],
        timeout: float,
    ) -> AgentResponse:
        req_headers: Dict[str, str] = dict(headers)
        lower_keys = {k.lower() for k in req_headers}

        passport = self._resolve_passport()
        if passport and HEADER_AGENT_PASS.lower() not in lower_keys:
            req_headers[HEADER_AGENT_PASS] = passport

        self._apply_rfc9421(method=method, url=url, hdrs=req_headers)

        req = urllib.request.Request(url=url, data=body_bytes, headers=req_headers, method=method.upper())
        opener = self._select_opener(url)
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read()
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                return AgentResponse(status=int(resp.status), headers=resp_headers, body=raw, url=url)
        except urllib.error.HTTPError as err:
            raw = err.read() if err.fp is not None else b""
            resp_headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
            return AgentResponse(status=int(err.code), headers=resp_headers, body=raw, url=url)

    def request(
        self,
        method: str,
        url: str,
        headers: Optional[Mapping[str, str]] = None,
        data: Optional[Union[bytes, str]] = None,
        json_body: Any = None,
        timeout: Optional[float] = None,
    ) -> AgentResponse:
        eff_timeout = float(timeout) if timeout is not None else self.timeout
        base_headers: Dict[str, str] = dict(headers or {})
        body_bytes: Optional[bytes] = None

        if json_body is not None:
            body_bytes = json.dumps(json_body).encode("utf-8")
            if not any(k.lower() == "content-type" for k in base_headers):
                base_headers["Content-Type"] = "application/json"
        elif isinstance(data, str):
            body_bytes = data.encode("utf-8")
        elif data is not None:
            body_bytes = bytes(data)

        initial = self._send_once(method, url, base_headers, body_bytes, eff_timeout)
        if not self.auto_solve_pow or initial.status != 403:
            return initial

        content_type = initial.headers.get("content-type", "").lower()
        if "application/problem+json" not in content_type:
            return initial

        try:
            problem = initial.json()
        except (ValueError, UnicodeDecodeError):
            return initial

        if not isinstance(problem, Mapping):
            return initial

        raw_issue_url = str(problem.get("issue_url") or "").strip()
        is_pow_required = problem.get("type") == PROBLEM_TYPE_POW_REQUIRED or bool(raw_issue_url)
        if not is_pow_required:
            return initial

        resolved_issue_url = urllib.parse.urljoin(url, raw_issue_url or self.issue_url)
        issue_payload: Dict[str, Any] = {}
        sk = problem.get("sitekey") or self.sitekey
        prov = problem.get("provider") or self.provider
        act = problem.get("action") or self.action
        if sk:
            issue_payload["sitekey"] = str(sk)
        if prov:
            issue_payload["provider"] = str(prov)
        if act:
            issue_payload["action"] = str(act)

        issue_headers: Dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        self._apply_rfc9421(method="POST", url=resolved_issue_url, hdrs=issue_headers)
        issue_req = urllib.request.Request(
            url=resolved_issue_url,
            data=json.dumps(issue_payload).encode("utf-8"),
            headers=issue_headers,
            method="POST",
        )
        opener = self._select_opener(resolved_issue_url)
        try:
            with opener.open(issue_req, timeout=eff_timeout) as issue_resp_raw:
                issued_data = json.loads(issue_resp_raw.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            raise RuntimeError(f"WordYeah PoW challenge issue failed with HTTP {err.code}") from err

        solved = solve_wordyeah_pow(issued_data)
        retry_headers = dict(base_headers)
        retry_headers[HEADER_CAPTCHA_TOKEN] = solved.token

        # Strictly single retry; never recurse.
        return self._send_once(method, url, retry_headers, body_bytes, eff_timeout)

    def get(self, url: str, headers: Optional[Mapping[str, str]] = None, timeout: Optional[float] = None) -> AgentResponse:
        return self.request("GET", url, headers=headers, timeout=timeout)

    def post(
        self,
        url: str,
        headers: Optional[Mapping[str, str]] = None,
        data: Optional[Union[bytes, str]] = None,
        json_body: Any = None,
        timeout: Optional[float] = None,
    ) -> AgentResponse:
        return self.request("POST", url, headers=headers, data=data, json_body=json_body, timeout=timeout)
