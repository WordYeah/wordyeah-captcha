# WordYeah Captcha Python SDK

Zero-dependency Python 3.9+ server-side verification SDK using the standard library `urllib.request`.

## Quick Start

```python
import os
from wordyeah_captcha import WordYeahVerifier, check_honeypot_and_timing

verifier = WordYeahVerifier(
    endpoint="https://captcha.example.com",
    secret=os.environ["WORDYEAH_SECRET"],
    sitekey="sk_public_demo",
    timeout=5.0,
    fail_open=False,  # Set True for comments/login degradation; keep False for signup/payment.
)

l1 = check_honeypot_and_timing(form.get("website"), int(form.get("rendered_at_ms", 0)))
if not l1.ok:
    raise PermissionError(l1.reason)

result = verifier.verify(form.get("cf-turnstile-response", ""), remote_ip=client_ip)
if not result.success:
    raise PermissionError(result.error_codes)
```

## 5-Minute Migration from Cloudflare Turnstile

Replace the Turnstile endpoint with `https://captcha.example.com/v1/siteverify` or use `verify_turnstile_or_wordyeah()` during a phased migration:

```python
result = verifier.verify_turnstile_or_wordyeah(
    token,
    remote_ip=client_ip,
    turnstile_secret=os.environ.get("TURNSTILE_SECRET"),
)
```

## Running Tests

```bash
python3 -m unittest discover -s sdk/python/tests -v
```
