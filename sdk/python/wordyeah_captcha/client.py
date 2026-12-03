import base64
import json
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

DEFAULT_TURNSTILE_ENDPOINT = "https://challenges.cloudflare.com/turnstile/v0/siteverify"


@dataclass(frozen=True)
class VerifyResult:
    success: bool
    degraded: bool = False
    error_codes: List[str] = field(default_factory=list)
    challenge_ts: Optional[str] = None
    hostname: Optional[str] = None
    sitekey: Optional[str] = None
    score: Optional[float] = None
    difficulty: Optional[int] = None
    provider: Optional[str] = None
    reason: Optional[str] = None

    @property
    def errorCodes(self) -> List[str]:
        return self.error_codes

    @property
    def challengeTs(self) -> Optional[str]:
        return self.challenge_ts

    def to_dict(self) -> Dict[str, Any]:
        return {
            "success": self.success,
            "degraded": self.degraded,
            "error_codes": list(self.error_codes),
            "challenge_ts": self.challenge_ts,
            "hostname": self.hostname,
            "sitekey": self.sitekey,
            "score": self.score,
            "difficulty": self.difficulty,
            "provider": self.provider,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class L1CheckResult:
    ok: bool
    reason: str


def looks_like_wordyeah_token(token: str) -> bool:
    trimmed = (token or "").strip()
    if not trimmed:
        return False
    if trimmed.startswith("wy_"):
        return True

    def _has_pow_fields(raw: str) -> bool:
        try:
            parsed = json.loads(raw)
        except (ValueError, TypeError):
            return False
        return isinstance(parsed, dict) and any(
            k in parsed for k in ("signature", "challenge", "algorithm")
        )

    if trimmed.startswith("{"):
        return _has_pow_fields(trimmed)

    normalized = trimmed.replace("-", "+").replace("_", "/")
    pad = len(normalized) % 4
    if pad:
        normalized += "=" * (4 - pad)
    try:
        decoded = base64.b64decode(normalized, validate=False).decode("utf-8")
    except Exception:
        return False
    return decoded.startswith("{") and _has_pow_fields(decoded)


def check_honeypot_and_timing(
    honeypot_value: Optional[str],
    rendered_at_unix_ms: int,
    min_elapsed_ms: int = 800,
    now_unix_ms: Optional[int] = None,
) -> L1CheckResult:
    if honeypot_value is not None and str(honeypot_value).strip() != "":
        return L1CheckResult(ok=False, reason="honeypot-filled")
    if not isinstance(rendered_at_unix_ms, int) or rendered_at_unix_ms <= 0:
        return L1CheckResult(ok=False, reason="invalid-timestamp")
    now = now_unix_ms if now_unix_ms is not None else int(time.time() * 1000)
    elapsed = now - rendered_at_unix_ms
    if elapsed < 0:
        return L1CheckResult(ok=False, reason="clock-skew")
    if elapsed < min_elapsed_ms:
        return L1CheckResult(ok=False, reason="submitted-too-fast")
    return L1CheckResult(ok=True, reason="ok")


class WordYeahVerifier:
    def __init__(
        self,
        endpoint: str,
        secret: str,
        *,
        sitekey: Optional[str] = None,
        timeout: float = 5.0,
        timeout_ms: Optional[int] = None,
        fail_open: bool = False,
        mode: Optional[str] = None,
    ) -> None:
        clean_endpoint = (endpoint or "").strip().rstrip("/")
        if not clean_endpoint:
            raise ValueError("endpoint is required")
        self.endpoint = clean_endpoint
        self._secret = (secret or "").strip()
        self.sitekey = sitekey.strip() if isinstance(sitekey, str) and sitekey.strip() else None
        if timeout_ms is not None and timeout_ms > 0:
            self.timeout = timeout_ms / 1000.0
        else:
            self.timeout = float(timeout) if timeout and timeout > 0 else 5.0
        self.fail_open = bool(fail_open)
        if mode in ("siteverify", "challenge"):
            self.mode = mode
        else:
            self.mode = "challenge" if "/v1/public/challenge/verify" in self.endpoint else "siteverify"

    def __repr__(self) -> str:
        return (
            f"WordYeahVerifier(endpoint={self.endpoint!r}, sitekey={self.sitekey!r}, "
            f"timeout={self.timeout!r}, fail_open={self.fail_open!r}, mode={self.mode!r})"
        )

    def _redact(self, text: str) -> str:
        if self._secret and self._secret in text:
            return text.replace(self._secret, "[REDACTED]")
        return text

    def _resolve_url(self, mode: str) -> str:
        if self.endpoint.endswith("/siteverify") or "/v1/public/challenge/verify" in self.endpoint:
            return self.endpoint
        if mode == "challenge":
            return f"{self.endpoint}/v1/public/challenge/verify"
        return f"{self.endpoint}/v1/siteverify"

    def _transient_failure(
        self,
        fail_open: bool,
        code: str,
        sitekey: Optional[str],
    ) -> VerifyResult:
        if fail_open:
            return VerifyResult(
                success=True,
                degraded=True,
                error_codes=[code],
                sitekey=sitekey,
                reason="degraded-fail-open",
            )
        return VerifyResult(
            success=False,
            degraded=False,
            error_codes=[code],
            sitekey=sitekey,
            reason="failed-closed",
        )

    def verify(
        self,
        token: str,
        remote_ip: Optional[str] = None,
        *,
        fail_open: Optional[bool] = None,
        timeout: Optional[float] = None,
        timeout_ms: Optional[int] = None,
        mode: Optional[str] = None,
        sitekey: Optional[str] = None,
    ) -> VerifyResult:
        active_sitekey = sitekey if sitekey is not None else self.sitekey
        trimmed_token = (token or "").strip()
        if not trimmed_token:
            return VerifyResult(
                success=False,
                degraded=False,
                error_codes=["missing-input-response"],
                sitekey=active_sitekey,
                reason="missing-token",
            )
        if not self._secret:
            return VerifyResult(
                success=False,
                degraded=False,
                error_codes=["missing-input-secret"],
                sitekey=active_sitekey,
                reason="missing-secret",
            )

        active_fail_open = self.fail_open if fail_open is None else bool(fail_open)
        if timeout_ms is not None and timeout_ms > 0:
            active_timeout = timeout_ms / 1000.0
        elif timeout is not None and timeout > 0:
            active_timeout = float(timeout)
        else:
            active_timeout = self.timeout
        active_mode = mode if mode in ("siteverify", "challenge") else self.mode
        url = self._resolve_url(active_mode)

        if active_mode == "challenge":
            payload: Dict[str, Any] = {
                "secret": self._secret,
                "token": trimmed_token,
                "response": trimmed_token,
            }
            if active_sitekey:
                payload["sitekey"] = active_sitekey
            if remote_ip and remote_ip.strip():
                payload["remoteip"] = remote_ip.strip()
            body = json.dumps(payload).encode("utf-8")
            content_type = "application/json"
        else:
            fields: Dict[str, str] = {
                "secret": self._secret,
                "response": trimmed_token,
            }
            if active_sitekey:
                fields["sitekey"] = active_sitekey
            if remote_ip and remote_ip.strip():
                fields["remoteip"] = remote_ip.strip()
            body = urllib.parse.urlencode(fields).encode("utf-8")
            content_type = "application/x-www-form-urlencoded"

        req = urllib.request.Request(
            url=url,
            data=body,
            headers={
                "Content-Type": content_type,
                "Accept": "application/json",
            },
            method="POST",
        )

        status_code = 0
        raw_body = ""
        try:
            with urllib.request.urlopen(req, timeout=active_timeout) as resp:
                status_code = int(getattr(resp, "status", resp.getcode()))
                raw_body = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            status_code = int(exc.code)
            try:
                raw_body = exc.read().decode("utf-8", errors="replace")
            except Exception:
                raw_body = ""
        except socket.timeout:
            return self._transient_failure(active_fail_open, "timeout", active_sitekey)
        except urllib.error.URLError as exc:
            is_timeout = isinstance(exc.reason, socket.timeout) or "timed out" in str(exc.reason).lower()
            code = "timeout" if is_timeout else "network-error"
            return self._transient_failure(active_fail_open, code, active_sitekey)
        except TimeoutError:
            return self._transient_failure(active_fail_open, "timeout", active_sitekey)
        except OSError:
            return self._transient_failure(active_fail_open, "network-error", active_sitekey)

        if status_code >= 500 or status_code == 0:
            return self._transient_failure(active_fail_open, "http-5xx", active_sitekey)

        try:
            decoded = json.loads(raw_body)
        except (ValueError, TypeError):
            if 400 <= status_code < 500:
                return VerifyResult(
                    success=False,
                    degraded=False,
                    error_codes=[f"http-{status_code}"],
                    sitekey=active_sitekey,
                    reason="http-4xx",
                )
            return self._transient_failure(active_fail_open, "invalid-response", active_sitekey)

        if not isinstance(decoded, dict):
            return self._transient_failure(active_fail_open, "invalid-response", active_sitekey)

        if "success" in decoded:
            success = bool(decoded["success"])
        elif "verified" in decoded:
            success = bool(decoded["verified"])
        elif "ok" in decoded:
            success = bool(decoded["ok"])
        else:
            success = False

        if status_code >= 400:
            success = False

        raw_errors = (
            decoded.get("error-codes")
            if isinstance(decoded.get("error-codes"), list)
            else decoded.get("error_codes")
            if isinstance(decoded.get("error_codes"), list)
            else decoded.get("errorCodes")
            if isinstance(decoded.get("errorCodes"), list)
            else []
        )
        error_codes = [self._redact(item) for item in raw_errors if isinstance(item, str) and item]
        if not success and not error_codes:
            error_codes.append(f"http-{status_code}" if status_code >= 400 else "verification-failed")

        challenge_ts = decoded.get("challenge_ts")
        if not isinstance(challenge_ts, str):
            alt_ts = decoded.get("challengeTs")
            challenge_ts = alt_ts if isinstance(alt_ts, str) else None

        hostname = decoded.get("hostname") if isinstance(decoded.get("hostname"), str) else None
        resp_sitekey = decoded.get("sitekey") if isinstance(decoded.get("sitekey"), str) else active_sitekey
        raw_score = decoded.get("score")
        score = float(raw_score) if isinstance(raw_score, (int, float)) and not isinstance(raw_score, bool) else None
        raw_diff = decoded.get("difficulty")
        difficulty = int(raw_diff) if isinstance(raw_diff, int) and not isinstance(raw_diff, bool) else None
        provider = decoded.get("provider") if isinstance(decoded.get("provider"), str) else None
        raw_reason = decoded.get("reason")
        reason = self._redact(raw_reason) if isinstance(raw_reason, str) else None
        degraded = bool(decoded.get("degraded", False))

        return VerifyResult(
            success=success,
            degraded=degraded,
            error_codes=error_codes,
            challenge_ts=challenge_ts,
            hostname=hostname,
            sitekey=resp_sitekey,
            score=score,
            difficulty=difficulty,
            provider=provider,
            reason=reason,
        )

    def verify_turnstile_or_wordyeah(
        self,
        token: str,
        remote_ip: Optional[str] = None,
        *,
        turnstile_secret: Optional[str] = None,
        turnstile_endpoint: str = DEFAULT_TURNSTILE_ENDPOINT,
        provider: str = "auto",
        fail_open: Optional[bool] = None,
        timeout: Optional[float] = None,
    ) -> VerifyResult:
        trimmed = (token or "").strip()
        if not trimmed:
            return VerifyResult(
                success=False,
                degraded=False,
                error_codes=["missing-input-response"],
                sitekey=self.sitekey,
                reason="missing-token",
            )

        ts_secret = (turnstile_secret or "").strip()
        use_turnstile = provider == "turnstile" or (
            provider == "auto" and bool(ts_secret) and not looks_like_wordyeah_token(trimmed)
        )
        if use_turnstile:
            ts_verifier = WordYeahVerifier(
                endpoint=turnstile_endpoint or DEFAULT_TURNSTILE_ENDPOINT,
                secret=ts_secret,
                timeout=self.timeout if timeout is None else timeout,
                fail_open=self.fail_open if fail_open is None else fail_open,
                mode="siteverify",
            )
            res = ts_verifier.verify(trimmed, remote_ip)
            if res.provider is None:
                return VerifyResult(
                    success=res.success,
                    degraded=res.degraded,
                    error_codes=res.error_codes,
                    challenge_ts=res.challenge_ts,
                    hostname=res.hostname,
                    sitekey=res.sitekey,
                    score=res.score,
                    difficulty=res.difficulty,
                    provider="turnstile",
                    reason=res.reason,
                )
            return res

        return self.verify(trimmed, remote_ip, fail_open=fail_open, timeout=timeout)
