# WordYeah Python AI Agent SDK (`sdk/python-agent`)

Zero-dependency Python client SDK for AI agents accessing WordYeah Captcha protected endpoints. Uses only the Python standard library (`hashlib`, `json`, `base64`, `urllib.request`, `time`, `hmac`) for `wordyeah-pow-v2`, `altcha-sha256-v1`, Agent Passport headers, and RFC 9457 `pow-required` single-retry challenge resolution.

零 pip 依赖的 Python AI 智能体客户端 SDK，仅用标准库即可完成 `wordyeah-pow-v2` 与 `altcha-sha256-v1` 本地算力求解、`X-WordYeah-Agent-Pass` 凭证头注入，以及 HTTP 403 `application/problem+json` (`pow-required`) 自动领取挑战与单次安全重试。若运行环境已安装 `cryptography`，还可直接启用 RFC 9421 Ed25519 HTTP 消息签名。

## Quick Start / 快速上手

```python
import os
from wordyeah_agent import WordYeahAgentClient, solve_wordyeah_pow

client = WordYeahAgentClient(
    agent_passport=os.environ.get("WORDYEAH_AGENT_PASSPORT", ""),
    sitekey="wy_pk_demo",
)

resp = client.post(
    "https://api.example.com/v1/query",
    json_body={"prompt": "hello"},
)
if resp.ok:
    print(resp.json())
```

## Optional RFC 9421 Ed25519 Signing / 可选 HTTP 消息签名

When `cryptography` is installed, pass `rfc9421` to `WordYeahAgentClient` or call `sign_rfc9421_request` directly:

```python
from wordyeah_agent import sign_rfc9421_request

sig_headers = sign_rfc9421_request(
    method="POST",
    url="https://api.example.com/v1/query",
    key_id="agent-prod-key-1",
    private_key_pem=os.environ["AGENT_ED25519_PRIVATE_KEY_PEM"],
    signature_agent="https://agent.example.com",
)
```

## Standalone PoW Solver / 独立算力求解

```python
solved = solve_wordyeah_pow(issue_response_json)
print(solved.provider, solved.solve_ms, solved.token)
```

## Test / 运行测试

```bash
python3 -m unittest discover -s sdk/python-agent -v
```
