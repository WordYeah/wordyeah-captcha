#!/usr/bin/env lua
-- Standalone test harness for wordyeah_edge_shield.lua
-- Runs on standard Lua 5.1 - 5.4 or LuaJIT 2.1 without OpenResty installed.

local script_dir = debug.getinfo(1, "S").source:match("@(.*/)") or "./"
package.path = script_dir .. "?.lua;" .. package.path

local shield = require("wordyeah_edge_shield")

local passed = 0
local failed = 0

local function assert_eq(actual, expected, msg)
    if actual ~= expected then
        failed = failed + 1
        io.stderr:write(string.format("[FAIL] %s\n  expected: %s\n  actual:   %s\n",
            msg, tostring(expected), tostring(actual)))
    else
        passed = passed + 1
    end
end

local function assert_true(cond, msg)
    if not cond then
        failed = failed + 1
        io.stderr:write(string.format("[FAIL] %s (expected truthy)\n", msg))
    else
        passed = passed + 1
    end
end

local function assert_false(cond, msg)
    if cond then
        failed = failed + 1
        io.stderr:write(string.format("[FAIL] %s (expected falsy)\n", msg))
    else
        passed = passed + 1
    end
end

-- Helper: build a mock OpenResty `ngx` object for deterministic unit testing.
local function new_mock_ngx(cfg)
    cfg = cfg or {}
    local req_headers = {}
    if cfg.headers then
        for k, v in pairs(cfg.headers) do
            req_headers[k] = v
        end
    end

    local shared_store = {}
    local shared_dicts = {}
    if cfg.with_shared_dict ~= false then
        shared_dicts[cfg.dict_name or "wordyeah_edge"] = {
            _store = shared_store,
            add = function(self, key, val, ttl)
                if self._store[key] ~= nil then
                    return false, "exists"
                end
                self._store[key] = { val = val, ttl = ttl }
                return true, nil
            end,
            get = function(self, key)
                local entry = self._store[key]
                return entry and entry.val or nil
            end,
        }
    end

    local logs = {}
    local body_chunks = {}
    local exited_status = nil

    local mock = {
        WARN = 5,
        ERR = 4,
        status = 200,
        header = {},
        var = cfg.var or {
            uri = "/",
            host = "example.com",
            scheme = "https",
            remote_addr = "203.0.113.10",
            server_protocol = "HTTP/2.0",
        },
        shared = shared_dicts,
        _logs = logs,
        _body_chunks = body_chunks,
        _req_headers = req_headers,
        _exited_status = function() return exited_status end,
        time = function() return cfg.now or 1796400000 end,
        log = function(lvl, ...)
            logs[#logs + 1] = table.concat({ ... }, "")
        end,
        say = function(s)
            body_chunks[#body_chunks + 1] = tostring(s)
        end,
        exit = function(code)
            exited_status = code
            return code
        end,
        req = {
            get_headers = function() return req_headers end,
            set_header = function(k, v) req_headers[k] = v end,
            clear_header = function(k)
                req_headers[k] = nil
                req_headers[string.lower(k)] = nil
            end,
            get_method = function() return cfg.method or "GET" end,
            read_body = function() end,
            get_body_data = function() return cfg.body or "" end,
        },
    }
    return mock
end

-- Helper: brute-force solve a PoW nonce in Lua for E2E verification.
local function solve_pow(nonce, difficulty)
    local n = 0
    while n < 200000 do
        if shield.verify_pow(nonce, n, difficulty) then
            return n
        end
        n = n + 1
    end
    return nil
end

-- ============================================================================
-- 1. SHA-256 & HMAC-SHA256 RFC Test Vectors
-- ============================================================================

assert_eq(
    shield.sha256_hex(""),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "SHA-256 empty string vector"
)

assert_eq(
    shield.sha256_hex("abc"),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    "SHA-256 'abc' vector"
)

assert_eq(
    shield.sha256_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    "SHA-256 448-bit two-block vector"
)

-- RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
assert_eq(
    shield.hmac_sha256_hex("Jefe", "what do ya want for nothing?"),
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    "HMAC-SHA256 RFC 4231 Test Case 2"
)

-- RFC 4231 Test Case 6: 131-byte key (0xaa repeated 131 times)
local long_key = string.rep(string.char(0xaa), 131)
assert_eq(
    shield.hmac_sha256_hex(long_key, "Test Using Larger Than Block-Size Key - Hash Key First"),
    "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
    "HMAC-SHA256 RFC 4231 Test Case 6 (>64 byte key)"
)

-- ============================================================================
-- 2. Constant-Time Compare & CIDR Matching
-- ============================================================================

assert_true(shield.constant_time_eq("abcdef1234", "abcdef1234"), "constant_time_eq matching")
assert_false(shield.constant_time_eq("abcdef1234", "abcdef1235"), "constant_time_eq last byte diff")
assert_false(shield.constant_time_eq("abcdef", "abcdef1"), "constant_time_eq length diff")
assert_false(shield.constant_time_eq(nil, "abc"), "constant_time_eq nil guard")

assert_true(shield.ip_matches_cidr("10.20.30.40", "10.0.0.0/8"), "CIDR /8 match")
assert_false(shield.ip_matches_cidr("11.20.30.40", "10.0.0.0/8"), "CIDR /8 mismatch")
assert_true(shield.ip_matches_cidr("192.168.1.42", "192.168.1.0/24"), "CIDR /24 match")
assert_true(shield.ip_matches_cidr("127.0.0.1", "127.0.0.1/32"), "CIDR /32 exact match")
assert_true(shield.ip_matches_cidr("::1", "::1"), "IPv6 exact match")
assert_false(shield.ip_matches_cidr("not-an-ip", "10.0.0.0/8"), "CIDR invalid IP rejected")

-- ============================================================================
-- 3. L1.5 Edge Risk Signal Injector
-- ============================================================================

-- 3a. Clean modern browser request
do
    local mock = new_mock_ngx({
        headers = {
            ["User-Agent"] = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
            ["Accept"] = "text/html,application/xhtml+xml",
            ["Accept-Language"] = "en-US,en;q=0.9",
        },
        var = { server_protocol = "HTTP/2.0", geoip2_data_asn = "4134" },
    })
    local res = shield.inject_risk_headers({ ngx = mock })
    assert_eq(res.score, 0, "clean browser score == 0")
    assert_eq(res.asn_risk, "low", "residential ASN risk == low")
    assert_eq(mock._req_headers["X-WordYeah-Risk-Score"], "0", "injected risk score header == 0")
    assert_eq(mock._req_headers["X-WordYeah-ASN-Risk"], "low", "injected ASN risk header == low")
end

-- 3b. Headless bot + HTTP/1.0 + missing Accept/Accept-Language + datacenter ASN + spoofed headers
do
    local mock = new_mock_ngx({
        headers = {
            ["User-Agent"] = "Mozilla/5.0 HeadlessChrome/128.0.0.0",
            ["X-WordYeah-Risk-Score"] = "0",
            ["X-WordYeah-ASN-Risk"] = "low",
        },
        var = { server_protocol = "HTTP/1.0", geoip2_data_asn = "AS14061" },
    })
    local res = shield.inject_risk_headers({ ngx = mock })
    assert_eq(res.score, 100, "high-risk bot clamped to 100")
    assert_eq(res.asn_risk, "datacenter", "AS14061 mapped to datacenter")
    assert_eq(mock._req_headers["X-WordYeah-Risk-Score"], "100", "spoofed score overwritten with 100")
    assert_eq(mock._req_headers["X-WordYeah-ASN-Risk"], "datacenter", "spoofed ASN overwritten with datacenter")
end

-- 3c. Custom ASN risk map override
do
    local mock = new_mock_ngx({
        headers = {
            ["User-Agent"] = "Mozilla/5.0 Firefox/132.0",
            ["Accept"] = "*/*",
            ["Accept-Language"] = "zh-CN",
        },
        var = { server_protocol = "HTTP/1.1", geoip_asn = "64512" },
    })
    local res = shield.inject_risk_headers({
        ngx = mock,
        asn_risk_map = { ["64512"] = "high" },
    })
    assert_eq(res.score, 35, "custom high ASN risk adds 35")
    assert_eq(res.asn_risk, "high", "custom high ASN risk tier")
end

-- ============================================================================
-- 4. Edge PoW Clearance Gate: Bypasses, Fail-Open, Challenge & Verification
-- ============================================================================

local SECRET = "test-secret-key-32-bytes-minimum-123456"

-- 4a. Safe bypasses
do
    local cases = {
        { uri = "/assets/main.js", expected = "bypass_static_asset" },
        { uri = "/img/hero.webp?v=2", expected = "bypass_static_asset" },
        { uri = "/.well-known/acme-challenge/xyz", expected = "bypass_prefix" },
        { uri = "/healthz", expected = "bypass_prefix" },
        { uri = "/_challenge/issue", expected = "bypass_prefix" },
    }
    for _, tc in ipairs(cases) do
        local mock = new_mock_ngx({
            var = { uri = tc.uri, host = "example.com", remote_addr = "203.0.113.5", scheme = "https" },
        })
        local res = shield.enforce_edge_clearance({
            ngx = mock,
            secret = SECRET,
            under_attack = true,
        })
        assert_true(res.allowed, "bypass allowed for " .. tc.uri)
        assert_eq(res.reason, tc.expected, "bypass reason for " .. tc.uri)
    end
end

-- 4b. Whitelisted CIDR bypass & search bot opt-in bypass
do
    local mock_ip = new_mock_ngx({
        var = { uri = "/wp-login.php", host = "example.com", remote_addr = "10.9.8.7", scheme = "https" },
    })
    local res_ip = shield.enforce_edge_clearance({
        ngx = mock_ip,
        secret = SECRET,
        under_attack = true,
        whitelist_cidrs = { "10.0.0.0/8" },
    })
    assert_eq(res_ip.reason, "bypass_whitelist_ip", "whitelisted CIDR bypasses gate")

    local mock_bot = new_mock_ngx({
        headers = { ["User-Agent"] = "Mozilla/5.0 (compatible; Googlebot/2.1)" },
        var = { uri = "/wp-login.php", host = "example.com", remote_addr = "66.249.66.1", scheme = "https" },
    })
    local res_bot = shield.enforce_edge_clearance({
        ngx = mock_bot,
        secret = SECRET,
        under_attack = true,
        allow_search_bots = true,
    })
    assert_eq(res_bot.reason, "bypass_search_bot", "configured search bot bypasses gate")
end

-- 4c. Strict Fail-Open guard when lua_shared_dict or secret is missing
do
    local mock_no_dict = new_mock_ngx({
        with_shared_dict = false,
        var = { uri = "/wp-login.php", host = "example.com", remote_addr = "203.0.113.9", scheme = "https" },
    })
    local res_no_dict = shield.enforce_edge_clearance({
        ngx = mock_no_dict,
        secret = SECRET,
        protected_paths = { "/wp-login.php" },
    })
    assert_true(res_no_dict.allowed, "missing shared dict fails open")
    assert_eq(res_no_dict.reason, "fail_open_no_shared_dict", "fail-open reason for missing shared dict")
    assert_true(#mock_no_dict._logs > 0, "fail-open logs a warning")

    local mock_no_secret = new_mock_ngx({
        var = { uri = "/wp-login.php", host = "example.com", remote_addr = "203.0.113.9", scheme = "https" },
    })
    local res_no_secret = shield.enforce_edge_clearance({
        ngx = mock_no_secret,
        secret = "",
        protected_paths = { "/wp-login.php" },
    })
    assert_true(res_no_secret.allowed, "missing secret fails open")
    assert_eq(res_no_secret.reason, "fail_open_no_secret", "fail-open reason for missing secret")
end

-- 4d. Protected paths filter (normal mode vs under_attack mode)
do
    local mock_pub = new_mock_ngx({
        var = { uri = "/about", host = "example.com", remote_addr = "203.0.113.9", scheme = "https" },
    })
    local res_pub = shield.enforce_edge_clearance({
        ngx = mock_pub,
        secret = SECRET,
        under_attack = false,
        protected_paths = { "/wp-login.php", "/register", "/api/auth" },
    })
    assert_true(res_pub.allowed, "unprotected path allowed in normal mode")
    assert_eq(res_pub.reason, "unprotected_path", "unprotected path reason")
end

-- 4e. Full End-to-End PoW Interstitial -> /_challenge/edge-pass -> Clearance Cookie Fast Path
do
    local mock_shared = new_mock_ngx({
        now = 1796400000,
        var = { uri = "/wp-login.php", host = "example.com", remote_addr = "203.0.113.20", scheme = "https" },
    })

    local exit_code = shield.enforce_edge_clearance({
        ngx = mock_shared,
        secret = SECRET,
        protected_paths = { "/wp-login.php" },
        pow_difficulty = 2,
        challenge_status = 202,
    })
    assert_eq(exit_code, 202, "missing cookie returns HTTP 202 interstitial")
    assert_eq(mock_shared.header["X-WordYeah-Edge-Shield"], "challenge", "challenge response header set")

    local html = table.concat(mock_shared._body_chunks, "")
    assert_true(html:find("crypto.subtle.digest", 1, true) ~= nil, "interstitial embeds Web Crypto SHA-256 solver")
    assert_false(html:find("http://", 1, true) ~= nil, "interstitial has zero external http:// references")
    assert_false(html:find("https://", 1, true) ~= nil, "interstitial has zero external https:// references")

    local token = html:match('var T="([^"]+)"')
    local nonce = html:match('N="([^"]+)"')
    assert_true(token ~= nil and nonce ~= nil, "extracted challenge token and nonce from interstitial")

    local sol = solve_pow(nonce, 2)
    assert_true(sol ~= nil, "found valid PoW solution for difficulty 2")

    -- Reject wrong PoW solution
    local mock_bad_pow = new_mock_ngx({
        now = 1796400005,
        method = "POST",
        body = "token=" .. token .. "&solution=999999999",
        var = { uri = "/_challenge/edge-pass", host = "example.com", scheme = "https" },
    })
    mock_bad_pow.shared = mock_shared.shared
    local bad_code = shield.handle_edge_pass({
        ngx = mock_bad_pow,
        secret = SECRET,
        pow_difficulty = 2,
    })
    assert_eq(bad_code, 403, "invalid PoW rejected with HTTP 403")

    -- Accept valid PoW solution and mint wy_edge_clearance cookie
    local mock_pass = new_mock_ngx({
        now = 1796400006,
        method = "POST",
        body = "token=" .. token .. "&solution=" .. tostring(sol),
        var = { uri = "/_challenge/edge-pass", host = "example.com", scheme = "https" },
    })
    mock_pass.shared = mock_shared.shared
    local ok_code = shield.handle_edge_pass({
        ngx = mock_pass,
        secret = SECRET,
        pow_difficulty = 2,
        clearance_ttl = 1800,
    })
    assert_eq(ok_code, 200, "valid PoW accepted with HTTP 200")
    local set_cookie = mock_pass.header["Set-Cookie"] or ""
    local minted = set_cookie:match("wy_edge_clearance=([^;]+)")
    assert_true(minted ~= nil, "Set-Cookie contains wy_edge_clearance")
    assert_true(set_cookie:find("HttpOnly", 1, true) ~= nil, "cookie sets HttpOnly")
    assert_true(set_cookie:find("Secure", 1, true) ~= nil, "cookie sets Secure on HTTPS")

    -- Replay of same challenge token MUST be rejected
    local mock_replay = new_mock_ngx({
        now = 1796400007,
        method = "POST",
        body = "token=" .. token .. "&solution=" .. tostring(sol),
        var = { uri = "/_challenge/edge-pass", host = "example.com", scheme = "https" },
    })
    mock_replay.shared = mock_shared.shared
    local replay_code = shield.handle_edge_pass({
        ngx = mock_replay,
        secret = SECRET,
        pow_difficulty = 2,
    })
    assert_eq(replay_code, 403, "replayed PoW token rejected with HTTP 403")
    assert_true(table.concat(mock_replay._body_chunks, ""):find("challenge_replayed", 1, true) ~= nil,
        "replay error reports challenge_replayed")

    -- Valid clearance cookie passes straight to origin
    local mock_valid = new_mock_ngx({
        now = 1796400100,
        headers = { ["Cookie"] = "other=1; wy_edge_clearance=" .. minted },
        var = { uri = "/wp-login.php", host = "example.com", remote_addr = "203.0.113.20", scheme = "https" },
    })
    mock_valid.shared = mock_shared.shared
    local res_valid = shield.enforce_edge_clearance({
        ngx = mock_valid,
        secret = SECRET,
        protected_paths = { "/wp-login.php" },
        pow_difficulty = 2,
    })
    assert_true(res_valid.allowed, "valid clearance cookie passes gate")
    assert_eq(res_valid.reason, "valid_clearance", "valid clearance fast-path reason")

    -- Expired clearance cookie triggers re-challenge (test 429 configurable status)
    local mock_expired = new_mock_ngx({
        now = 1796405000,
        headers = { ["Cookie"] = "wy_edge_clearance=" .. minted },
        var = { uri = "/wp-login.php", host = "example.com", remote_addr = "203.0.113.20", scheme = "https" },
    })
    mock_expired.shared = mock_shared.shared
    local exp_code = shield.enforce_edge_clearance({
        ngx = mock_expired,
        secret = SECRET,
        protected_paths = { "/wp-login.php" },
        pow_difficulty = 2,
        challenge_status = 429,
    })
    assert_eq(exp_code, 429, "expired clearance cookie returns configured HTTP 429")
    assert_eq(mock_expired.header["Retry-After"], "3", "429 response includes Retry-After")

    -- Tampered signature triggers re-challenge
    local tampered = minted:sub(1, -2) .. (minted:sub(-1) == "a" and "b" or "a")
    local mock_tampered = new_mock_ngx({
        now = 1796400100,
        headers = { ["Cookie"] = "wy_edge_clearance=" .. tampered },
        var = { uri = "/wp-login.php", host = "example.com", remote_addr = "203.0.113.20", scheme = "https" },
    })
    mock_tampered.shared = mock_shared.shared
    local tamp_code = shield.enforce_edge_clearance({
        ngx = mock_tampered,
        secret = SECRET,
        protected_paths = { "/wp-login.php" },
        pow_difficulty = 2,
    })
    assert_eq(tamp_code, 202, "tampered cookie signature rejected and re-challenged")

    -- Different Host header (cross-site cookie replay) triggers re-challenge
    local mock_wrong_host = new_mock_ngx({
        now = 1796400100,
        headers = { ["Cookie"] = "wy_edge_clearance=" .. minted },
        var = { uri = "/wp-login.php", host = "other.example.org", remote_addr = "203.0.113.20", scheme = "https" },
    })
    mock_wrong_host.shared = mock_shared.shared
    local host_code = shield.enforce_edge_clearance({
        ngx = mock_wrong_host,
        secret = SECRET,
        protected_paths = { "/wp-login.php" },
        pow_difficulty = 2,
    })
    assert_eq(host_code, 202, "host-mismatched clearance cookie rejected")
end

-- ============================================================================
-- Summary
-- ============================================================================

print(string.format("wordyeah_edge_shield tests: %d passed, %d failed", passed, failed))
if failed > 0 then
    os.exit(1)
end
