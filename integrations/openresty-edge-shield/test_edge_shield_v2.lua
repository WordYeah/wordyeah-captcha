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
end

print(string.format("wordyeah_edge_shield_v2 tests: %d passed, %d failed", passed, failed))
if failed > 0 then os.exit(1) end
