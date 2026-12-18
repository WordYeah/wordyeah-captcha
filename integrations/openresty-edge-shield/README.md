# WordYeah Captcha OpenResty / CyberCDN Edge Shield

Production-ready OpenResty Lua shield designed for `sy1-dual` OpenResty gateways and CyberCDN edge nodes (`hk-edge`, `cn-heyuan`). It provides two zero-origin-hit edge layers while storing zero visitor PII:

1. **L1.5 Edge Risk Signal Injector (`inject_risk_headers`)**: Evaluates request headers, HTTP protocol version, automation markers, and optional GeoIP/ASN risk tables in memory, then injects `X-WordYeah-Risk-Score` (`0..100`) and `X-WordYeah-ASN-Risk` (`low` | `medium` | `high` | `datacenter`) before proxying to `wordyeah-captcha` (v0.2.1+). Any client-spoofed values are stripped first.
2. **Edge PoW Clearance Cookie Gate (`enforce_edge_clearance` + `handle_edge_pass`)**: Guards high-value endpoints (`/wp-login.php`, `/register`, `/api/auth`) or all non-static routes in Under-Attack Mode using an HMAC-SHA256 signed `wy_edge_clearance` cookie (`exp.nonce.sig` verified in constant time). Valid cookies pass straight to origin at ~0.05ms overhead. Missing, expired, or invalid cookies receive a tiny self-contained HTML interstitial with an embedded Web Crypto SHA-256 PoW solver (zero external domain dependencies) that redeems clearance via `POST /_challenge/edge-pass` and reloads automatically.

## Files

| File | Purpose |
| :--- | :--- |
| `wordyeah_edge_shield.lua` | Core Lua module (`v0.2.0`) compatible with OpenResty LuaJIT 2.1 (Lua 5.1) and standard Lua 5.1-5.4. Auto-selects `resty.openssl`, `resty.sha256`, or pure-Lua SHA-256/HMAC-SHA256, and supports `risk_driven = true` dynamic-difficulty PoW escalation. |
| `wordyeah_ja4.lua` | Pure-Lua open-source core JA4 & JA4H fingerprinter (`ssl_client_hello_by_lua_block` on OpenResty >= 1.29.2.1; zero C patches, zero commercial JA4+ databases). |
| `wordyeah_bot_verify.lua` | Verified search-bot CIDR & optional cached rDNS validator (`Googlebot`, `Bingbot`, `Applebot`, `Baiduspider`, `DuckDuckBot`, `YandexBot`, `Sogou`) with `+50` spoofing penalty. |
| `wordyeah_honeypot.lua` | Static invisible `nofollow` honeypot trap returning clean `404`/`410` and asynchronously firing HMAC-signed `/24` or `/64` subnet feedback to `POST /internal/v1/risk/feedback`. |
| `nginx-snippet.conf` | Copy-paste ready OpenResty `http {}` and `server {}` configuration with `lua_shared_dict`, `access_by_lua_block`, `/_challenge/edge-pass`, and same-origin `/_challenge/*` proxy. |
| `test_edge_shield.lua` / `test_edge_shield_v2.lua` | Standalone unit and end-to-end test suites (121 checks) runnable via `lua` or `luajit` without OpenResty installed. |

## Quick Deployment (OpenResty / CyberCDN Edge)

1. Copy `wordyeah_edge_shield.lua` onto the edge node:
   ```bash
   sudo install -d /etc/openresty/lua
   sudo cp integrations/openresty-edge-shield/wordyeah_edge_shield.lua /etc/openresty/lua/
   ```
2. Generate a 32-byte edge HMAC secret and expose it to OpenResty:
   ```bash
   openssl rand -hex 32
   ```
   Declare `env WORDYEAH_EDGE_SECRET;` in the top-level `nginx.conf` context and set `WORDYEAH_EDGE_SECRET` in your systemd unit or container environment.
3. Merge `nginx-snippet.conf` into your `http {}` and `server {}` blocks, ensuring `lua_shared_dict wordyeah_edge 10m;` is declared.
4. Configure `WORDYEAH_TRUSTED_PROXIES` on `wordyeah-captcha` to include the OpenResty node IP (for example `127.0.0.1,::1` or the internal mesh IP) so `wordyeah-captcha` honors `X-WordYeah-Risk-Score` and `X-WordYeah-ASN-Risk`.
5. Validate and reload OpenResty:
   ```bash
   openresty -t && openresty -s reload
   ```

## Configuration Reference

### `inject_risk_headers(opts)`

| Option | Default | Description |
| :--- | :--- | :--- |
| `asn` | `nil` | Explicit ASN override (for example `"AS14061"` or `14061`). |
| `asn_var` | `geoip2_data_asn` / `geoip_asn` / `wordyeah_asn` | Nginx variable name containing the client ASN. |
| `asn_risk_map` | `{}` | Custom table mapping ASN strings/numbers to `"low"`, `"medium"`, `"high"`, or `"datacenter"`. |
| `datacenter_asns` | `{}` | List of additional datacenter ASNs mapped to `"datacenter"`. |
| `use_default_asn_map` | `true` | Enables built-in common cloud/datacenter ASN mappings (AWS, GCP, Azure, DigitalOcean, Hetzner, OVH, Vultr, Alibaba Cloud, Tencent Cloud, and others). |
| `automation_markers` | built-in list | Case-insensitive substrings checked against `User-Agent` and `Sec-Ch-Ua`. |

### `enforce_edge_clearance(opts)` and `handle_edge_pass(opts)`

| Option | Default | Description |
| :--- | :--- | :--- |
| `secret` | required | Shared HMAC-SHA256 signing secret. If empty, `enforce_edge_clearance` logs a warning and fails open. |
| `shared_dict` | `"wordyeah_edge"` | Name of `lua_shared_dict` used for single-use PoW replay protection. If missing, fails open with a warning. |
| `cookie_name` | `"wy_edge_clearance"` | Clearance cookie name (`exp.nonce.sig`). |
| `under_attack` | `false` | When `true`, guards all non-bypassed routes. When `false`, guards only `protected_paths`. |
| `protected_paths` | `{}` | Exact paths or path prefixes protected during normal operation (for example `"/wp-login.php"`, `"/register"`, `"/api/auth"`). |
| `pow_difficulty` | `4` | Leading hex zeros required for SHA-256 PoW (clamped to `1..6`). |
| `challenge_status` | `202` | Interstitial HTTP status code (`202`, `429`, or `503`). |
| `clearance_ttl` | `1800` | Signed clearance cookie lifetime in seconds. |
| `challenge_ttl` | `120` | Signed PoW challenge token lifetime in seconds. |
| `bind_host` | `true` | Binds clearance and challenge signatures to the lowercase `Host` header. |
| `whitelist_cidrs` | `{}` | IPv4 CIDR ranges or exact IPs that bypass the PoW gate. |
| `allow_search_bots` | `false` | Optional verified search-engine bypass (enforces official CIDR ranges / optional cached rDNS via `wordyeah_bot_verify.lua` and adds `+50` penalty on spoofed bot UAs). |
| `risk_driven` | `false` | When `true`, passes low-risk human browsers (`score < challenge_threshold`, default `35`) with zero friction and escalates only suspicious traffic to dynamic-difficulty PoW (`base`, `+1`, `+2`, bound inside the signed challenge token). |
| `challenge_threshold` | `35` | Minimum L1.5 risk score required to trigger Edge PoW when `risk_driven = true` and `under_attack = false`. |
| `bypass_extensions` | built-in static assets | Table of lowercase extensions (`.css`, `.js`, `.png`, `.webp`, `.woff2`, and others) that bypass the gate. |
| `bypass_prefixes` | `/.well-known/`, `/_challenge/`, `/health*`, `/ping` | URI prefixes that always bypass the gate. |

## Security and Privacy Guarantees

- **Zero visitor PII storage**: Risk scoring and clearance verification operate purely in memory on request metadata and never log or persist raw visitor IP addresses, User-Agents, or cookies.
- **Anti-spoofing**: `inject_risk_headers` clears client-supplied `X-WordYeah-Risk-Score` and `X-WordYeah-ASN-Risk` headers before writing edge-computed values.
- **Constant-time HMAC verification**: Clearance and challenge signatures are verified using byte-wise constant-time comparison.
- **Single-use PoW redemption**: Consumed challenge nonces are recorded in `lua_shared_dict` with TTL to block token replay.
- **Strict fail-open guard**: If `lua_shared_dict` or the HMAC secret is unconfigured, the gate logs a `WARN` message and passes traffic through instead of locking out visitors.

## Running Local Tests

```bash
lua integrations/openresty-edge-shield/test_edge_shield.lua
lua integrations/openresty-edge-shield/test_edge_shield_v2.lua
# or with LuaJIT:
luajit integrations/openresty-edge-shield/test_edge_shield.lua
luajit integrations/openresty-edge-shield/test_edge_shield_v2.lua
```
