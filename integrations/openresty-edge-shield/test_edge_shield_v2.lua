-- Unit & regression test suite for WordYeah Edge Shield v0.2.0:
--   * Pure-Lua Open-Source Core JA4 & JA4H (wordyeah_ja4.lua)
--   * Verified Search-Bot CIDR/rDNS & Spoofing Penalty (wordyeah_bot_verify.lua)
--   * Risk-Driven Dynamic-Difficulty Edge PoW Gate (wordyeah_edge_shield.lua)
--   * Static Honeypot Trap -> HMAC Signed /internal/v1/risk/feedback (wordyeah_honeypot.lua)

package.path = "./?.lua;" .. package.path

local shield = require("wordyeah_edge_shield")
local ja4 = require("wordyeah_ja4")
local bots = require("wordyeah_bot_verify")
local honeypot = require("wordyeah_honeypot")

local passed, failed = 0, 0
local function assert_eq(got, want, msg)
    if got == want then
        passed = passed + 1
    else
        failed = failed + 1
        io.stderr:write(string.format("[FAIL] %s: got=%s want=%s\n", msg, tostring(got), tostring(want)))
    end
end

local function assert_true(cond, msg)
    if cond then
        passed = passed + 1
    else
        failed = failed + 1
        io.stderr:write(string.format("[FAIL] %s: expected true\n", msg))
    end
end

local function new_mock_dict()
    local store = {}
    return {
        get = function(_, k) return store[k] end,
        set = function(_, k, v) store[k] = v; return true end,
        add = function(_, k, v)
            if store[k] ~= nil then return false, "exists" end
            store[k] = v
            return true, nil
        end,
    }
end

-- 1. Core JA4 computation: GREASE filtering, sorting, SNI, ALPN, TLS 1.3 vs 1.2
do
    local chrome_ja4 = ja4.compute_ja4({
        protocol = "t",
        supported_versions = { 0x0a0a, 0x0304, 0x0303 },
        sni = "captcha.wenpai.net",
        ciphers = { 0x1a1a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035 },
        extensions = { 0x2a2a, 0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x000d, 0x0012, 0x0033, 0x002d, 0x002b, 0x001b, 0x0015 },
        alpn = "h2",
    }, shield.sha256_hex)
    assert_true(chrome_ja4:sub(1, 10) == "t13d1515h2", "Chrome TLS1.3 JA4 section_a filters GREASE and counts 15 ciphers / 15 exts: " .. chrome_ja4)
    assert_eq(#chrome_ja4, 36, "JA4 total length is 36 chars (10 + 1 + 12 + 1 + 12)")

    local raw_alpn = string.char(0, 12, 2) .. "h2" .. string.char(8) .. "http/1.1"
    assert_eq(ja4.parse_first_alpn(raw_alpn), "h2", "parse_first_alpn extracts h2")

    local curl_tls12_ja4 = ja4.compute_ja4({
        protocol = "t",
        supported_versions = { 0x0303 },
        sni = "103.39.67.25",
        ciphers = { 0xc02f, 0xc030, 0x009c },
        extensions = { 0x000a, 0x000b, 0x000d },
        alpn = "",
    }, shield.sha256_hex)
    assert_true(curl_tls12_ja4:sub(1, 10) == "t12i030300", "IP-literal TLS1.2 script JA4 section_a: " .. curl_tls12_ja4)

    local ja4h = ja4.compute_ja4h_prefix("GET", "HTTP/2.0", {
        ["Accept"] = "*/*",
        ["Accept-Language"] = "zh-CN,zh;q=0.9",
        ["Cookie"] = "a=1",
        ["Referer"] = "https://wuyan.org/",
    })
    assert_eq(ja4h, "ge20cr02zhcn", "JA4H prefix captures method/proto/cookie/referer/count/lang")
end

-- 2. Verified Search-Bot CIDR vs Spoofed Googlebot UA
do
    local real_g = bots.verify_search_bot(
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        "66.249.66.1",
        shield.ip_matches_cidr
    )
    assert_true(real_g.is_bot_ua and real_g.verified and not real_g.spoofed, "Official Googlebot CIDR passes")
    assert_eq(real_g.bot_name, "googlebot", "Bot name identified as googlebot")

    local fake_g = bots.verify_search_bot(
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        "45.133.1.99",
        shield.ip_matches_cidr
    )
    assert_true(fake_g.is_bot_ua and not fake_g.verified and fake_g.spoofed, "Spoofed Googlebot from non-Google IP flagged")

    local real_baidu = bots.verify_search_bot("Baiduspider+(+http://www.baidu.com/search/spider.htm)", "180.76.15.20", shield.ip_matches_cidr)
    assert_true(real_baidu.verified and not real_baidu.spoofed, "Official Baiduspider CIDR passes")

    -- rDNS callback + shared_dict cache
    local rdns_calls = 0
    local dict = new_mock_dict()
    local mock_ngx = { shared = { wordyeah_edge = dict } }
    local r1 = bots.verify_search_bot("Googlebot/2.1", "8.8.8.8", shield.ip_matches_cidr, {
        ngx = mock_ngx,
        verify_rdns = function(ip) rdns_calls = rdns_calls + 1; return "crawl-8-8-8-8.googlebot.com" end,
    })
    local r2 = bots.verify_search_bot("Googlebot/2.1", "8.8.8.8", shield.ip_matches_cidr, {
        ngx = mock_ngx,
        verify_rdns = function(ip) rdns_calls = rdns_calls + 1; return "crawl-8-8-8-8.googlebot.com" end,
    })
    assert_true(r1.verified and r2.verified and rdns_calls == 1, "rDNS verification caches result in shared_dict")
end

-- 3. Risk-Driven Dynamic Edge PoW Gate
do
    local dict = new_mock_dict()
    local secret = "unit-test-edge-secret-32bytes-minimum"

    -- 3a. Normal human browser with matching TLS 1.3 JA4 -> ZERO friction low_risk_pass!
    local human_ngx = {
        time = function() return 1700000000 end,
        var = { uri = "/document/CB-000760", host = "library.cocobook.com", remote_addr = "114.80.10.20", server_protocol = "HTTP/2.0", connection = "101" },
        req = {
            get_headers = function()
                return {
                    ["User-Agent"] = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
                    ["Accept-Language"] = "zh-CN,zh;q=0.9",
                    ["Sec-Fetch-Mode"] = "navigate",
                }
            end,
        },
        ctx = { wordyeah_ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1" },
        shared = { wordyeah_edge = dict },
    }
    local r_human = shield.enforce_edge_clearance({
        ngx = human_ngx,
        secret = secret,
        risk_driven = true,
        challenge_threshold = 35,
        pow_difficulty = 2,
        allow_search_bots = true,
    })
    assert_true(r_human.allowed and r_human.reason == "low_risk_pass", "Clean human browser gets zero-friction low_risk_pass")
    assert_eq(r_human.risk.score, 0, "Clean human browser risk score == 0")

    -- 3b. Spoofed Chrome UA with Python/TLS1.2 JA4 + AWS ASN -> triggers dynamic PoW (diff = base+1 = 3)
    local scraper_ngx = {
        time = function() return 1700000000 end,
        var = { uri = "/document/CB-000760", host = "library.cocobook.com", remote_addr = "54.12.34.56", server_protocol = "HTTP/1.1", connection = "102" },
        req = {
            get_headers = function()
                return {
                    ["User-Agent"] = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
                }
            end,
        },
        ctx = { wordyeah_ja4 = "t12d040500_000000000000_000000000000" },
        shared = { wordyeah_edge = dict },
    }
    local r_scraper = shield.enforce_edge_clearance({
        ngx = scraper_ngx,
        secret = secret,
        asn = "AS16509",
        risk_driven = true,
        challenge_threshold = 35,
        pow_difficulty = 1,
    })
    assert_true(not r_scraper.allowed and r_scraper.reason == "challenge_issued", "High-risk JA4+ASN scraper triggers edge PoW")
    assert_eq(r_scraper.difficulty, 3, "Score >= 90 escalates difficulty by +2 (1 -> 3)")

    -- 3c. Verify dynamic difficulty is cryptographically bound inside token & verified by handle_edge_pass
    local sol = nil
    for n = 0, 100000 do
        if shield.verify_pow(r_scraper.nonce, n, r_scraper.difficulty) then
            sol = n
            break
        end
    end
    assert_true(sol ~= nil, "Found valid PoW solution for dynamic difficulty=" .. tostring(r_scraper.difficulty))

    local pass_res = shield.handle_edge_pass({
        ngx = scraper_ngx,
        secret = secret,
        pow_difficulty = 1, -- base diff is 1, token enforces 3!
        raw_body = "token=" .. r_scraper.token .. "&solution=" .. tostring(sol),
    })
    assert_true(pass_res.ok and pass_res.status == 200, "handle_edge_pass accepts dynamic-difficulty solved token")

    -- 3d. Spoofed Googlebot UA from non-Google IP is NOT bypassed and gets +50 penalty -> challenged!
    local spoof_bot_ngx = {
        time = function() return 1700000000 end,
        var = { uri = "/document/CB-000760", host = "library.cocobook.com", remote_addr = "45.133.1.99", server_protocol = "HTTP/1.1" },
        req = {
            get_headers = function()
                return { ["User-Agent"] = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)" }
            end,
        },
        shared = { wordyeah_edge = dict },
    }
    local r_spoof = shield.enforce_edge_clearance({
        ngx = spoof_bot_ngx,
        secret = secret,
        risk_driven = true,
        allow_search_bots = true,
        pow_difficulty = 2,
    })
    assert_true(not r_spoof.allowed and r_spoof.reason == "challenge_issued", "Spoofed Googlebot blocked by risk-driven PoW")
    assert_true(r_spoof.risk.score >= 50, "Spoofed Googlebot receives >= 50 risk penalty")

    -- 3e. Shared-SNI fallback: modern Chrome UA over TLSv1.2 triggers tls_ua_mismatch (+40) even without ClientHello JA4
    local tls12_risk = shield.compute_edge_risk({
        ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
        accept_language = "zh-CN",
        sec_fetch_mode = "cors",
        ssl_protocol = "TLSv1.2",
    })
    assert_eq(tls12_risk.score, 40, "Chrome UA over TLSv1.2 fallback scores +40 (tls_ua_mismatch)")
end

-- 4. Static Honeypot Trap -> HMAC Signed /internal/v1/risk/feedback
do
    assert_eq(honeypot.ip_to_feedback_prefix("203.0.113.42"), "203.0.113.0/24", "IPv4 normalized to /24")
    assert_eq(honeypot.ip_to_feedback_prefix("2001:db8:abcd:12::99"), "2001:db8:abcd:12::/64", "IPv6 normalized to /64")

    local captured_req = nil
    local trap_res = honeypot.handle_trap({
        remote_addr = "203.0.113.42",
        feedback_hmac_secret = "shared-feedback-secret",
        severity = "high",
        ttl_seconds = 1800,
        send_feedback = function(req) captured_req = req end,
    })
    assert_eq(trap_res.status, 404, "Honeypot returns clean 404 (no AI-slop pages)")
    assert_true(trap_res.feedback_sent and captured_req ~= nil, "Honeypot dispatches signed feedback request")
    assert_eq(captured_req.prefix, "203.0.113.0/24", "Feedback targets /24 subnet only (zero individual IP PII)")
    local expected_sig = "sha256=" .. shield.hmac_sha256_hex("shared-feedback-secret", captured_req.body)
    assert_eq(captured_req.headers["X-WordYeah-Signature"], expected_sig, "X-WordYeah-Signature matches controlplane.VerifySignature")

    -- Whitelisted internal IP does not trigger feedback
    local wl_sent = false
    local wl_res = honeypot.handle_trap({
        remote_addr = "127.0.0.1",
        whitelist_cidrs = { "127.0.0.0/8" },
        feedback_hmac_secret = "shared-feedback-secret",
        send_feedback = function() wl_sent = true end,
    })
    assert_true(wl_res.whitelisted and not wl_sent, "Whitelisted loopback IP never fires honeypot feedback")

    -- P1-5: feedback body uses "reason" matching Go /internal/v1/risk/feedback
    assert_true(captured_req.body:find('"reason":"edge_honeypot"', 1, true) ~= nil, "Honeypot payload sends 'reason' field")

    -- P1-5: IPv4-mapped IPv6 normalizes to IPv4 /24, invalid IPv6 rejected
    assert_eq(honeypot.ip_to_feedback_prefix("::ffff:203.0.113.42"), "203.0.113.0/24", "IPv4-mapped IPv6 normalizes to /24")
    assert_eq(honeypot.ip_to_feedback_prefix("[::ffff:198.51.100.7]"), "198.51.100.0/24", "Bracketed IPv4-mapped IPv6 normalizes to /24")
    assert_eq(honeypot.ip_to_feedback_prefix("foo:bar::baz"), nil, "Invalid hex IPv6 rejected")

    -- P1-5: Verified search bot is exempted from honeypot feedback
    local bot_sent = false
    local bot_res = honeypot.handle_trap({
        remote_addr = "2001:4860:4801:5::1",
        ua = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
        feedback_hmac_secret = "shared-feedback-secret",
        send_feedback = function() bot_sent = true end,
    })
    assert_true(bot_res.verified_bot and not bot_sent, "Verified IPv6 Googlebot exempted from honeypot penalty")

    -- P1-5: cosocket brackets IPv6 Host header and checks HTTP status
    local sent_raw = nil
    local ok_send, err_send = honeypot._send_raw_cosocket({
        host = "::1",
        port = 16091,
        path = "/internal/v1/risk/feedback",
        body = '{"prefix":"203.0.113.0/24"}',
        headers = { ["X-WordYeah-Signature"] = "sha256=abc" },
    }, {
        socket = {
            tcp = function()
                return {
                    settimeout = function() end,
                    connect = function() return true end,
                    send = function(_, raw) sent_raw = raw; return #raw end,
                    receive = function() return "HTTP/1.1 200 OK" end,
                    close = function() end,
                }
            end,
        },
    })
    assert_true(ok_send and err_send == nil, "cosocket succeeds on HTTP 200")
    assert_true(sent_raw and sent_raw:find("Host: [::1]:16091", 1, true) ~= nil, "cosocket brackets IPv6 literal in Host header")

    local fail_send, fail_err = honeypot._send_raw_cosocket({
        host = "127.0.0.1",
        port = 16091,
        path = "/internal/v1/risk/feedback",
        body = '{}',
        headers = { ["X-WordYeah-Signature"] = "sha256=bad" },
    }, {
        socket = {
            tcp = function()
                return {
                    settimeout = function() end,
                    connect = function() return true end,
                    send = function(_, raw) return #raw end,
                    receive = function() return "HTTP/1.1 401 Unauthorized" end,
                    close = function() end,
                }
            end,
        },
    })
    assert_true(not fail_send and fail_err == "http_401", "cosocket returns error on non-2xx HTTP status")
end

-- 5. Security & Regression Tests (P0-2, P1-1, P1-4, P1-6, P2-2)
do
    -- P0-2: Captured JA4 takes priority over client-spoofed SSL-JA4 / X-SSL-JA4 headers
    local dict = new_mock_dict()
    local spoof_ja4_ngx = {
        var = {
            remote_addr = "114.80.10.20",
            server_protocol = "HTTP/2.0",
            ssl_protocol = "TLSv1.2",
            http_ssl_ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1", -- client spoof!
        },
        req = {
            get_headers = function()
                return {
                    ["User-Agent"] = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
                    ["Accept-Language"] = "en-US",
                    ["Sec-Fetch-Mode"] = "navigate",
                    ["X-SSL-JA4"] = "t13d1516h2_8daaf6152771_e5627efa2ab1", -- client spoof!
                }
            end,
        },
        shared = { wordyeah_edge = dict },
    }
    local spoof_res = shield.compute_edge_risk({ ngx = spoof_ja4_ngx })
    assert_eq(spoof_res.score, 40, "Client-spoofed SSL-JA4 / X-SSL-JA4 ignored by default; TLSv1.2 mismatch still adds +40")

    -- When captured JA4 is present in ngx.ctx, it beats even trust_ja4_header=true
    spoof_ja4_ngx.ctx = { wordyeah_ja4 = "t12d040500_000000000000_000000000000" }
    local cap_res = shield.compute_edge_risk({ ngx = spoof_ja4_ngx, trust_ja4_header = true })
    assert_eq(cap_res.score, 40, "Captured ClientHello JA4 takes priority over client header")

    -- P1-1: IPv6 CIDR matching and IPv6 official search bots
    assert_true(bots.ip_matches_cidr("2001:4860:4801:5::1", "2001:4860:4801::/48"), "IPv6 /48 match")
    assert_true(shield.ip_matches_cidr("2001:4860:4801:ffff::99", "2001:4860:4801::/48"), "shield.ip_matches_cidr IPv6 /48 match")
    assert_true(not bots.ip_matches_cidr("2001:4860:4802::1", "2001:4860:4801::/48"), "IPv6 /48 mismatch")
    assert_true(bots.ip_matches_cidr("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1/128"), "IPv6 expanded vs compressed /128")
    assert_true(bots.ip_matches_cidr("::ffff:66.249.66.1", "66.249.64.0/19"), "IPv4-mapped IPv6 matches IPv4 CIDR")
    assert_true(not bots.ip_matches_cidr("not:valid:ipv6::zz", "2001:db8::/32"), "Malformed IPv6 rejected")

    local v6_google = bots.verify_search_bot("Googlebot/2.1", "2001:4860:4801:12::a")
    assert_true(v6_google.verified and not v6_google.spoofed, "IPv6 Googlebot verified")
    local v6_bing = bots.verify_search_bot("bingbot/2.0", "2620:1ec:c11::200")
    assert_true(v6_bing.verified and not v6_bing.spoofed, "IPv6 Bingbot verified")
    local v6_apple = bots.verify_search_bot("Applebot/0.1", "2620:149:a44::10")
    assert_true(v6_apple.verified and not v6_apple.spoofed, "IPv6 Applebot verified")
    local v6_yandex = bots.verify_search_bot("YandexBot/3.0", "2a02:6b8:b010::1")
    assert_true(v6_yandex.verified and not v6_yandex.spoofed, "IPv6 YandexBot verified")
    local v6_baidu = bots.verify_search_bot("Baiduspider/2.0", "2400:da00:2::29")
    assert_true(v6_baidu.verified and not v6_baidu.spoofed, "IPv6 Baiduspider verified")

    -- P1-4: detect_agent_auth cache key is scoped by host + sitekey
    local shared_agent_dict = new_mock_dict()
    local verify_count = 0
    local hdrs_ap = { ["X-WordYeah-Agent-Pass"] = "wy_ap_v1.eyJhIjoiMSJ9.c2ln" }
    local ok_a = shield.detect_agent_auth(hdrs_ap, {
        ngx = { shared = { wordyeah_edge = shared_agent_dict }, var = { host = "site-a.example.com" } },
        sitekey = "pk_a",
        verify_agent = function() verify_count = verify_count + 1; return true end,
    })
    assert_true(ok_a and verify_count == 1, "Site A passport verified and cached")
    local ok_b = shield.detect_agent_auth(hdrs_ap, {
        ngx = { shared = { wordyeah_edge = shared_agent_dict }, var = { host = "site-b.example.com" } },
        sitekey = "pk_b",
        verify_agent = function() verify_count = verify_count + 1; return false end,
    })
    assert_true((not ok_b) and verify_count == 2, "Site B does NOT hit Site A positive agent cache")

    -- P1-6: DTLS version ordering (DTLS 1.2 0xfefd > DTLS 1.0 0xfeff; DTLS 1.3 0xfefc > DTLS 1.2 0xfefd)
    local dtls12 = ja4.compute_ja4({
        protocol = "d",
        supported_versions = { 0xfeff, 0xfefd },
        sni = "example.com",
        ciphers = { 0xc02f },
        extensions = { 0x000a },
    }, shield.sha256_hex)
    assert_eq(dtls12:sub(1, 3), "dd2", "DTLS 1.2 (0xfefd) beats DTLS 1.0 (0xfeff)")
    local dtls13 = ja4.compute_ja4({
        protocol = "d",
        supported_versions = { 0xfeff, 0xfefd, 0xfefc },
        sni = "example.com",
        ciphers = { 0x1301 },
        extensions = { 0x000a },
    }, shield.sha256_hex)
    assert_eq(dtls13:sub(1, 3), "dd3", "DTLS 1.3 (0xfefc) beats DTLS 1.2 & 1.0")

    -- P1-6: Multi-value Accept-Language table in JA4H
    local ja4h_multi = ja4.compute_ja4h_prefix("GET", "HTTP/2.0", {
        ["Accept-Language"] = { "en-US,en;q=0.9", "zh-CN;q=0.8" },
        ["Cookie"] = { "a=1", "b=2" },
    })
    assert_eq(ja4h_multi, "ge20cn01enus", "Multi-value Accept-Language table handled cleanly in JA4H")

    -- P2-2: verify_pow rejects inf, -inf, nan, scientific notation, non-integers
    assert_true(not shield.verify_pow("nonce123", "inf", 1), "verify_pow rejects 'inf'")
    assert_true(not shield.verify_pow("nonce123", "-inf", 1), "verify_pow rejects '-inf'")
    assert_true(not shield.verify_pow("nonce123", "nan", 1), "verify_pow rejects 'nan'")
    assert_true(not shield.verify_pow("nonce123", math.huge, 1), "verify_pow rejects math.huge")
    assert_true(not shield.verify_pow("nonce123", 0 / 0, 1), "verify_pow rejects NaN number")
    assert_true(not shield.verify_pow("nonce123", "1e2", 1), "verify_pow rejects scientific notation string")
    assert_true(not shield.verify_pow("nonce123", "12.5", 1), "verify_pow rejects decimal string")

    -- P2-2: risk_driven verifies clearance cookie BEFORE computing risk score (e.g. skips rDNS callback)
    local rdns_ran = false
    local cookie_secret = "risk-driven-fastpath-secret-32bytes"
    local valid_cookie = shield.sign_clearance_cookie(cookie_secret, 1700000900, "abcdef123456", "example.com")
    local cleared_ngx = {
        time = function() return 1700000000 end,
        var = {
            uri = "/protected",
            host = "example.com",
            remote_addr = "45.133.1.99",
            server_protocol = "HTTP/1.0",
            cookie_wy_edge_clearance = valid_cookie,
        },
        req = { get_headers = function() return { ["User-Agent"] = "Googlebot/2.1" } end },
        shared = { wordyeah_edge = dict },
    }
    local fast_res = shield.enforce_edge_clearance({
        ngx = cleared_ngx,
        secret = cookie_secret,
        risk_driven = true,
        verify_rdns = function() rdns_ran = true; return false end,
    })
    assert_true(fast_res.allowed and fast_res.reason == "valid_clearance", "risk_driven returns valid_clearance before risk scoring")
    assert_true(not rdns_ran, "risk_driven skips rDNS/risk scoring when clearance cookie is valid")
end

print(string.format("wordyeah_edge_shield_v2 tests: %d passed, %d failed", passed, failed))
if failed > 0 then os.exit(1) end
