-- WordYeah Captcha OpenResty / CyberCDN Edge Shield
-- Compatible with OpenResty (LuaJIT 2.1 / Lua 5.1) and standard Lua 5.1 - 5.4.
-- Zero visitor PII storage; strict fail-open guard on unconfigured shared dict.

local M = {
    _VERSION = "0.2.0",
}

local has_ja4, ja4_mod = pcall(require, "wordyeah_ja4")
local has_bot_verify, bot_verify_mod = pcall(require, "wordyeah_bot_verify")

local floor = math.floor
local byte = string.byte
local char = string.char
local sub = string.sub
local lower = string.lower
local format = string.format
local find = string.find
local match = string.match
local gmatch = string.gmatch
local rep = string.rep
local concat = table.concat

-- ============================================================================
-- Bitwise Adapter (native LuaJIT `bit` when available, pure-Lua 32-bit fallback)
-- ============================================================================

local has_bit, bitlib = pcall(require, "bit")
local band, bor, bxor, bnot, rshift, lshift, rrotate

if has_bit and bitlib and bitlib.band and bitlib.ror then
    band = function(a, b) return bitlib.band(a, b) % 4294967296 end
    bor = function(a, b) return bitlib.bor(a, b) % 4294967296 end
    bxor = function(a, b) return bitlib.bxor(a, b) % 4294967296 end
    bnot = function(a) return bitlib.bnot(a) % 4294967296 end
    rshift = function(a, n) return bitlib.rshift(a, n) % 4294967296 end
    lshift = function(a, n) return bitlib.lshift(a, n) % 4294967296 end
    rrotate = function(a, n) return bitlib.ror(a, n) % 4294967296 end
else
    band = function(a, b)
        a = a % 4294967296
        b = b % 4294967296
        local res, p = 0, 1
        while a > 0 and b > 0 do
            local ra, rb = a % 2, b % 2
            if ra == 1 and rb == 1 then
                res = res + p
            end
            a = floor(a / 2)
            b = floor(b / 2)
            p = p * 2
        end
        return res
    end

    bor = function(a, b)
        a = a % 4294967296
        b = b % 4294967296
        local res, p = 0, 1
        while a > 0 or b > 0 do
            local ra, rb = a % 2, b % 2
            if ra == 1 or rb == 1 then
                res = res + p
            end
            a = floor(a / 2)
            b = floor(b / 2)
            p = p * 2
        end
        return res
    end

    bxor = function(a, b)
        a = a % 4294967296
        b = b % 4294967296
        local res, p = 0, 1
        while a > 0 or b > 0 do
            local ra, rb = a % 2, b % 2
            if ra ~= rb then
                res = res + p
            end
            a = floor(a / 2)
            b = floor(b / 2)
            p = p * 2
        end
        return res
    end

    bnot = function(a)
        return 4294967295 - (a % 4294967296)
    end

    rshift = function(a, n)
        return floor((a % 4294967296) / (2 ^ n))
    end

    lshift = function(a, n)
        return ((a % 4294967296) * (2 ^ n)) % 4294967296
    end

    rrotate = function(a, n)
        a = a % 4294967296
        n = n % 32
        if n == 0 then return a end
        local lo = a % (2 ^ n)
        local hi = floor(a / (2 ^ n))
        return (hi + lo * (2 ^ (32 - n))) % 4294967296
    end
end

-- ============================================================================
-- SHA-256 & HMAC-SHA256 Adapter
-- Priority: resty.openssl -> resty.sha256 -> pure-Lua RFC 6234 / RFC 2104
-- ============================================================================

local has_ossl_hmac, ossl_hmac = pcall(require, "resty.openssl.hmac")
local has_ossl_digest, ossl_digest = pcall(require, "resty.openssl.digest")
local has_resty_sha256, resty_sha256 = pcall(require, "resty.sha256")
local has_resty_str, resty_str = pcall(require, "resty.string")

local function to_hex(bin)
    if has_resty_str and resty_str and resty_str.to_hex then
        return resty_str.to_hex(bin)
    end
    local out = {}
    for i = 1, #bin do
        out[i] = format("%02x", byte(bin, i))
    end
    return concat(out)
end

-- Pure-Lua SHA-256 constants (RFC 6234)
local SHA256_K = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

local function pure_sha256_bin(msg)
    msg = tostring(msg or "")
    local len_bits = #msg * 8
    local pad_len = (55 - (#msg % 64)) % 64
    local hi_bits = floor(len_bits / 4294967296)
    local lo_bits = len_bits % 4294967296
    local len_bytes = char(
        floor(hi_bits / 16777216) % 256,
        floor(hi_bits / 65536) % 256,
        floor(hi_bits / 256) % 256,
        hi_bits % 256,
        floor(lo_bits / 16777216) % 256,
        floor(lo_bits / 65536) % 256,
        floor(lo_bits / 256) % 256,
        lo_bits % 256
    )
    local padded = msg .. "\128" .. rep("\0", pad_len) .. len_bytes

    local h0 = 0x6a09e667
    local h1 = 0xbb67ae85
    local h2 = 0x3c6ef372
    local h3 = 0xa54ff53a
    local h4 = 0x510e527f
    local h5 = 0x9b05688c
    local h6 = 0x1f83d9ab
    local h7 = 0x5be0cd19

    local w = {}
    for chunk = 1, #padded, 64 do
        for i = 0, 15 do
            local j = chunk + i * 4
            local b1, b2, b3, b4 = byte(padded, j, j + 3)
            w[i + 1] = b1 * 16777216 + b2 * 65536 + b3 * 256 + b4
        end
        for i = 17, 64 do
            local w15 = w[i - 15]
            local w2 = w[i - 2]
            local s0 = bxor(bxor(rrotate(w15, 7), rrotate(w15, 18)), rshift(w15, 3))
            local s1 = bxor(bxor(rrotate(w2, 17), rrotate(w2, 19)), rshift(w2, 10))
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) % 4294967296
        end

        local a, b, c, d, e, f, g, h = h0, h1, h2, h3, h4, h5, h6, h7
        for i = 1, 64 do
            local S1 = bxor(bxor(rrotate(e, 6), rrotate(e, 11)), rrotate(e, 25))
            local ch = bxor(band(e, f), band(bnot(e), g))
            local temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) % 4294967296
            local S0 = bxor(bxor(rrotate(a, 2), rrotate(a, 13)), rrotate(a, 22))
            local maj = bxor(bxor(band(a, b), band(a, c)), band(b, c))
            local temp2 = (S0 + maj) % 4294967296

            h = g
            g = f
            f = e
            e = (d + temp1) % 4294967296
            d = c
            c = b
            b = a
            a = (temp1 + temp2) % 4294967296
        end

        h0 = (h0 + a) % 4294967296
        h1 = (h1 + b) % 4294967296
        h2 = (h2 + c) % 4294967296
        h3 = (h3 + d) % 4294967296
        h4 = (h4 + e) % 4294967296
        h5 = (h5 + f) % 4294967296
        h6 = (h6 + g) % 4294967296
        h7 = (h7 + h) % 4294967296
    end

    local words = { h0, h1, h2, h3, h4, h5, h6, h7 }
    local out = {}
    for i = 1, 8 do
        local v = words[i]
        out[i] = char(
            floor(v / 16777216) % 256,
            floor(v / 65536) % 256,
            floor(v / 256) % 256,
            v % 256
        )
    end
    return concat(out)
end

local function sha256_bin(msg)
    if has_ossl_digest and ossl_digest then
        local d = ossl_digest.new("sha256")
        if d then
            local bin = d:final(msg)
            if bin then return bin end
        end
    end
    if has_resty_sha256 and resty_sha256 then
        local s = resty_sha256:new()
        if s then
            s:update(msg)
            local bin = s:final()
            if bin then return bin end
        end
    end
    return pure_sha256_bin(msg)
end

function M.sha256_hex(msg)
    return to_hex(sha256_bin(tostring(msg or "")))
end

function M.hmac_sha256_hex(key, msg)
    key = tostring(key or "")
    msg = tostring(msg or "")
    if has_ossl_hmac and ossl_hmac then
        local hm = ossl_hmac.new(key, "sha256")
        if hm then
            local bin = hm:final(msg)
            if bin then return to_hex(bin) end
        end
    end
    local block_size = 64
    if #key > block_size then
        key = sha256_bin(key)
    end
    if #key < block_size then
        key = key .. rep("\0", block_size - #key)
    end
    local o_pad, i_pad = {}, {}
    for i = 1, block_size do
        local kb = byte(key, i)
        o_pad[i] = char(bxor(kb, 0x5c))
        i_pad[i] = char(bxor(kb, 0x36))
    end
    local inner = sha256_bin(concat(i_pad) .. msg)
    return to_hex(sha256_bin(concat(o_pad) .. inner))
end

-- Constant-time string comparison to prevent HMAC timing side channels.
function M.constant_time_eq(a, b)
    if type(a) ~= "string" or type(b) ~= "string" then
        return false
    end
    local len_a = #a
    local len_b = #b
    if len_a ~= len_b then
        return false
    end
    local diff = 0
    for i = 1, len_a do
        diff = bor(diff, bxor(byte(a, i), byte(b, i)))
    end
    return diff == 0
end

-- ============================================================================
-- Runtime & ngx Adapter Helpers
-- ============================================================================

local _override_ngx = nil

function M._set_ngx(mock_ngx)
    _override_ngx = mock_ngx
end

local function get_ngx(opts)
    if opts and opts.ngx then
        return opts.ngx
    end
    if _override_ngx then
        return _override_ngx
    end
    return _G.ngx
end

local function now_sec(n)
    if n and n.time then
        return n.time()
    end
    return os.time()
end

local function log_msg(n, level_name, msg)
    if n and n.log then
        local lvl = n[level_name] or 4
        n.log(lvl, "[wordyeah-edge-shield] ", msg)
    end
end

local function trim(s)
    if type(s) ~= "string" then return "" end
    return (s:gsub("^%s+", ""):gsub("%s+$", ""))
end

local function get_header(headers, name)
    if type(headers) ~= "table" then return "" end
    local v = headers[name]
    if v == nil then
        v = headers[lower(name)]
    end
    if v == nil then
        local target = lower(name)
        for k, val in pairs(headers) do
            if type(k) == "string" and lower(k) == target then
                v = val
                break
            end
        end
    end
    if type(v) == "table" then
        v = v[1]
    end
    if type(v) ~= "string" then
        return ""
    end
    return trim(v)
end

local function generate_nonce(n, bytes_len)
    bytes_len = bytes_len or 16
    local has_resty_rand, resty_rand = pcall(require, "resty.random")
    if has_resty_rand and resty_rand and resty_rand.bytes then
        local raw = resty_rand.bytes(bytes_len, true)
        if raw then
            return to_hex(raw)
        end
    end
    local seed_parts = {
        tostring(now_sec(n)),
        tostring(os.clock()),
        tostring(math.random(100000, 999999999)),
        tostring(math.random(100000, 999999999)),
    }
    return sub(M.sha256_hex(concat(seed_parts, ":")), 1, bytes_len * 2)
end

-- ============================================================================
-- IPv4 CIDR & Bypass Helpers
-- ============================================================================

local function parse_ipv4(ip)
    if type(ip) ~= "string" then return nil end
    local a, b, c, d = match(ip, "^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then return nil end
    a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
    if a > 255 or b > 255 or c > 255 or d > 255 then return nil end
    return a * 16777216 + b * 65536 + c * 256 + d
end

function M.ip_matches_cidr(ip, cidr)
    if has_bot_verify and bot_verify_mod and bot_verify_mod.ip_matches_cidr then
        return bot_verify_mod.ip_matches_cidr(ip, cidr)
    end
    if type(ip) ~= "string" or type(cidr) ~= "string" then
        return false
    end
    if ip == cidr then
        return true
    end
    local net_str, prefix_str = match(cidr, "^([^/]+)/(%d+)$")
    if not net_str then
        return false
    end
    local prefix = tonumber(prefix_str)
    local ip_num = parse_ipv4(ip)
    local net_num = parse_ipv4(net_str)
    if not ip_num or not net_num or not prefix or prefix < 0 or prefix > 32 then
        return false
    end
    if prefix == 0 then
        return true
    end
    local shift = 32 - prefix
    return floor(ip_num / (2 ^ shift)) == floor(net_num / (2 ^ shift))
end

M.DEFAULT_BYPASS_EXTENSIONS = {
    [".css"] = true, [".js"] = true, [".mjs"] = true,
    [".png"] = true, [".jpg"] = true, [".jpeg"] = true, [".gif"] = true,
    [".webp"] = true, [".avif"] = true, [".svg"] = true, [".ico"] = true,
    [".woff"] = true, [".woff2"] = true, [".ttf"] = true, [".eot"] = true,
    [".map"] = true, [".txt"] = true, [".xml"] = true,
}

M.DEFAULT_BYPASS_PREFIXES = {
    "/.well-known/",
    "/_challenge/",
    "/health",
    "/healthz",
    "/readyz",
    "/livez",
    "/ping",
}

M.DEFAULT_SEARCH_BOT_MARKERS = {
    "googlebot",
    "bingbot",
    "baiduspider",
    "duckduckbot",
    "yandexbot",
    "applebot",
    "slurp",
}

local function starts_with(str, prefix)
    return sub(str, 1, #prefix) == prefix
end

local function has_bypass_extension(uri, ext_map)
    local clean_uri = match(uri, "^([^?]+)") or uri
    local ext = match(lower(clean_uri), "(%.[a-z0-9]+)$")
    if ext and ext_map[ext] then
        return true
    end
    return false
end

-- ============================================================================
-- Feature 1: L1.5 Edge Risk Signal Injector (Zero PII Storage)
-- ============================================================================

M.DEFAULT_AUTOMATION_MARKERS = {
    "headlesschrome",
    "phantomjs",
    "selenium",
    "playwright",
    "puppeteer",
    "python-requests",
    "python-urllib",
    "curl/",
    "wget/",
    "go-http-client",
    "scrapy",
    "aiohttp",
    "node-fetch",
    "axios/",
    "httpclient",
    "libwww-perl",
    "zgrab",
    "masscan",
    "nikto",
    "sqlmap",
}

-- Configurable default datacenter/cloud ASN table (numeric ASN strings -> tier).
M.DEFAULT_ASN_RISK_MAP = {
    ["14061"]  = "datacenter", -- DigitalOcean
    ["24940"]  = "datacenter", -- Hetzner
    ["16276"]  = "datacenter", -- OVHcloud
    ["16509"]  = "datacenter", -- AWS
    ["14618"]  = "datacenter", -- AWS
    ["15169"]  = "datacenter", -- Google Cloud
    ["396982"] = "datacenter", -- Google Cloud
    ["8075"]   = "datacenter", -- Microsoft Azure
    ["20473"]  = "datacenter", -- Vultr / Choopa
    ["63949"]  = "datacenter", -- Akamai / Linode
    ["45102"]  = "datacenter", -- Alibaba Cloud
    ["37963"]  = "datacenter", -- Alibaba Cloud
    ["132203"] = "datacenter", -- Tencent Cloud
    ["45090"]  = "datacenter", -- Tencent Cloud
    ["51167"]  = "datacenter", -- Contabo
    ["31898"]  = "datacenter", -- Oracle Cloud
    ["9009"]   = "datacenter", -- M247
    ["12876"]  = "datacenter", -- Scaleway
}

local VALID_ASN_RISKS = {
    low = true,
    medium = true,
    high = true,
    datacenter = true,
}

local ASN_RISK_SCORES = {
    low = 0,
    medium = 15,
    datacenter = 25,
    high = 35,
}

local EDGE_ASN_RISK_SCORES = {
    low = 0,
    medium = 20,
    datacenter = 35,
    high = 45,
}

local AGENT_PASS_PREFIX = "wy_ap_v1."

local function extract_agent_auth_candidate(headers, ctx)
    ctx = ctx or {}
    local agent_pass = ctx.agent_pass
    if agent_pass == nil then
        agent_pass = get_header(headers, "X-WordYeah-Agent-Pass")
    else
        agent_pass = trim(tostring(agent_pass))
    end
    if agent_pass ~= "" and match(agent_pass, "^wy_ap_v1%.[^%.%s]+%.[^%.%s]+$") then
        return "agent_passport", agent_pass
    end

    local sig_input = ctx.signature_input
    if sig_input == nil then
        sig_input = get_header(headers, "Signature-Input")
    else
        sig_input = trim(tostring(sig_input))
    end
    local sig = ctx.signature
    if sig == nil then
        sig = get_header(headers, "Signature")
    else
        sig = trim(tostring(sig))
    end
    if sig_input ~= "" and sig ~= "" then
        return "rfc9421", sig_input .. "\n" .. sig
    end

    return nil, nil
end

local function verify_agent_via_subrequest(n, subreq_uri, agent_method, headers, ctx)
    if not (n and n.location and n.location.capture) then
        return false
    end
    local opts = {
        method = n.HTTP_POST or 8,
    }
    if type(ctx.agent_verify_body) == "string" then
        opts.body = ctx.agent_verify_body
    end
    local ok_cap, res = pcall(n.location.capture, subreq_uri, opts)
    if not ok_cap or type(res) ~= "table" or res.status ~= 200 then
        return false
    end
    local body = tostring(res.body or "")
    if match(body, '"success"%s*:%s*true') or match(body, '"verified"%s*:%s*true') then
        return true
    end
    return false
end

-- Verifies AI Agent credentials (WordYeah Agent Passport or RFC 9421).
-- Fails closed unless an explicit verifier callback (`ctx.verify_agent`) or
-- OpenResty verification subrequest (`ctx.agent_verify_subrequest`, e.g.
-- `/_wordyeah/verify-agent` proxied to wordyeah-captcha) confirms validity.
-- Never returns true for unverified client headers.
function M.detect_agent_auth(headers, ctx)
    ctx = ctx or {}
    local agent_method, credential = extract_agent_auth_candidate(headers, ctx)
    if not agent_method then
        return false, nil
    end

    local n = get_ngx(ctx)
    local dict_name = ctx.shared_dict or "wordyeah_edge"
    local shared_dict = n and n.shared and n.shared[dict_name]

    local cache_ttl = tonumber(ctx.agent_verify_cache_ttl)
    if cache_ttl == nil then
        cache_ttl = 30
    end
    if cache_ttl > 120 then
        cache_ttl = 120
    end

    local cache_key = nil
    if agent_method == "agent_passport" and cache_ttl > 0 and shared_dict and shared_dict.get then
        local vars = ctx.var or (n and n.var) or {}
        local scope_host = lower(trim(tostring(ctx.host or vars.host or get_header(headers, "Host") or "")))
        local scope_sitekey = trim(tostring(ctx.sitekey or ""))
        cache_key = "agent_ok:ap:" .. M.sha256_hex(scope_host .. "\0" .. scope_sitekey .. "\0" .. credential)
        local ok_get, cached = pcall(shared_dict.get, shared_dict, cache_key)
        if ok_get and (cached == true or cached == 1) then
            return true, agent_method
        end
    end

    local verified = false
    if type(ctx.verify_agent) == "function" then
        local ok_fn, res = pcall(ctx.verify_agent, agent_method, headers, ctx)
        verified = (ok_fn and res == true)
    elseif type(ctx.agent_verify_subrequest) == "string" and ctx.agent_verify_subrequest ~= "" then
        verified = verify_agent_via_subrequest(n, ctx.agent_verify_subrequest, agent_method, headers, ctx)
    else
        -- Fail closed: unverified headers must never bypass Edge PoW or zero risk score.
        return false, nil
    end

    if not verified then
        return false, nil
    end

    if cache_key and shared_dict and shared_dict.set then
        pcall(shared_dict.set, shared_dict, cache_key, true, cache_ttl)
    end
    return true, agent_method
end

local function normalize_asn(raw)
    if raw == nil then return "" end
    local s = trim(tostring(raw))
    if s == "" then return "" end
    local digits = match(s, "^[Aa][Ss](%d+)$") or match(s, "^(%d+)$")
    return digits or ""
end

local function has_any_marker(val, markers)
    if val == "" then return false end
    local lv = lower(val)
    for i = 1, #markers do
        if find(lv, markers[i], 1, true) then
            return true
        end
    end
    return false
end

local function is_modern_browser_ua(ua, markers)
    if type(ua) ~= "string" or ua == "" then
        return false
    end
    local lv = lower(ua)
    if has_any_marker(lv, markers or M.DEFAULT_AUTOMATION_MARKERS) then
        return false
    end
    if has_any_marker(lv, M.DEFAULT_SEARCH_BOT_MARKERS) then
        return false
    end
    return find(lv, "chrome/", 1, true) ~= nil
        or find(lv, "crios/", 1, true) ~= nil
        or find(lv, "edg/", 1, true) ~= nil
        or find(lv, "firefox/", 1, true) ~= nil
        or find(lv, "fxios/", 1, true) ~= nil
        or find(lv, "safari/", 1, true) ~= nil
end

-- Inspects a FoxIO JA4 TLS client fingerprint (e.g. "t13d1516h2_8daaf6152771_e5627efa2ab1")
-- and returns true when it exhibits legacy TLS (t12/t11/t10) or script/non-browser stack traits.
local function is_non_browser_ja4(ja4)
    if type(ja4) ~= "string" then
        return false
    end
    local lv = lower(trim(ja4))
    if lv == "" then
        return false
    end
    if starts_with(lv, "t12") or starts_with(lv, "t11") or starts_with(lv, "t10")
        or starts_with(lv, "ts3") or starts_with(lv, "d12") or starts_with(lv, "q12") then
        return true
    end
    if find(lv, "script", 1, true) or find(lv, "python", 1, true)
        or find(lv, "curl", 1, true) or find(lv, "golang", 1, true)
        or find(lv, "go-http", 1, true) or find(lv, "openssl", 1, true) then
        return true
    end

    local proto, ver, sni, ciphers_s, exts_s, alpn =
        match(lv, "^([tqd])(%d%d)([di])(%d%d)(%d%d)([a-z0-9][a-z0-9])")
    if not proto then
        return true
    end
    if ver ~= "13" or sni ~= "d" or alpn == "00" then
        return true
    end
    local ciphers = tonumber(ciphers_s) or 0
    local exts = tonumber(exts_s) or 0
    if ciphers < 8 or exts < 8 then
        return true
    end
    return false
end

function M.resolve_asn_risk(raw_asn, opts)
    opts = opts or {}
    local asn = normalize_asn(raw_asn)
    if asn == "" then
        return "low"
    end

    if opts.asn_risk_map then
        local custom = opts.asn_risk_map[asn] or opts.asn_risk_map["AS" .. asn] or opts.asn_risk_map[tonumber(asn)]
        if custom and VALID_ASN_RISKS[lower(tostring(custom))] then
            return lower(tostring(custom))
        end
    end

    if opts.datacenter_asns then
        for i = 1, #opts.datacenter_asns do
            if normalize_asn(opts.datacenter_asns[i]) == asn then
                return "datacenter"
            end
        end
    end

    if opts.use_default_asn_map ~= false then
        local def = M.DEFAULT_ASN_RISK_MAP[asn]
        if def then
            return def
        end
    end

    return "low"
end

function M.compute_risk(opts)
    opts = opts or {}
    local n = get_ngx(opts)
    local headers = {}
    if n and n.req and n.req.get_headers then
        headers = n.req.get_headers(100) or {}
    end
    local vars = (n and n.var) or {}

    local score = 0
    local signals = {}

    local ua = get_header(headers, "User-Agent")
    local sec_ch_ua = get_header(headers, "Sec-Ch-Ua")
    local accept = get_header(headers, "Accept")
    local accept_lang = get_header(headers, "Accept-Language")
    local proto = tostring(vars.server_protocol or "")

    local markers = opts.automation_markers or M.DEFAULT_AUTOMATION_MARKERS
    if ua == "" then
        score = score + 25
        signals[#signals + 1] = "missing_ua"
    elseif has_any_marker(ua, markers) or has_any_marker(sec_ch_ua, markers) then
        score = score + 40
        signals[#signals + 1] = "automation_ua"
    end

    if accept == "" then
        score = score + 15
        signals[#signals + 1] = "missing_accept"
    end

    if accept_lang == "" then
        score = score + 15
        signals[#signals + 1] = "missing_accept_language"
    end

    if proto == "HTTP/1.0" then
        score = score + 20
        signals[#signals + 1] = "http_1_0"
    end

    local raw_asn = opts.asn
    if raw_asn == nil then
        local asn_var = opts.asn_var
        if asn_var and vars[asn_var] then
            raw_asn = vars[asn_var]
        else
            raw_asn = vars.geoip2_data_asn or vars.geoip_asn or vars.wordyeah_asn or ""
        end
    end

    local asn_risk = M.resolve_asn_risk(raw_asn, opts)
    local asn_delta = ASN_RISK_SCORES[asn_risk] or 0
    if asn_delta > 0 then
        score = score + asn_delta
        signals[#signals + 1] = "asn_" .. asn_risk
    end

    if score < 0 then score = 0 end
    if score > 100 then score = 100 end

    return {
        score = floor(score),
        asn_risk = asn_risk,
        signals = signals,
    }
end

-- Pure-Lua JA4/ASN & Agent-aware L1.5 edge risk scorer for CyberCDN / OpenResty.
-- Returns { score = 0..100, asn_risk = "low"|"medium"|"datacenter"|"high",
--           signals = {...}, agent_bypass = bool, auth_method = string|nil }.
function M.compute_edge_risk(ctx)
    ctx = ctx or {}
    local n = get_ngx(ctx)
    local vars = ctx.var or (n and n.var) or {}
    local headers = ctx.headers
    if type(headers) ~= "table" then
        headers = {}
        if n and n.req and n.req.get_headers then
            headers = n.req.get_headers(100) or {}
        end
    end

    local asn_risk = nil
    if ctx.asn_risk and VALID_ASN_RISKS[lower(tostring(ctx.asn_risk))] then
        asn_risk = lower(tostring(ctx.asn_risk))
    else
        local raw_asn = ctx.asn
        if raw_asn == nil then
            local asn_var = ctx.asn_var
            if asn_var and vars[asn_var] then
                raw_asn = vars[asn_var]
            else
                raw_asn = vars.geoip2_data_asn or vars.geoip_asn or vars.wordyeah_asn or ""
            end
        end
        asn_risk = M.resolve_asn_risk(raw_asn, ctx)
    end

    if ctx.allow_agent_pass == true then
        local is_agent, agent_method = M.detect_agent_auth(headers, ctx)
        if is_agent then
            return {
                score = 0,
                asn_risk = asn_risk,
                signals = { "agent_" .. agent_method },
                agent_bypass = true,
                auth_method = agent_method,
            }
        end
    end

    local score = 0
    local signals = {}

    local ua = ctx.ua or ctx.user_agent or get_header(headers, "User-Agent")
    ua = trim(tostring(ua or ""))
    local sec_ch_ua = trim(tostring(ctx.sec_ch_ua or get_header(headers, "Sec-Ch-Ua") or ""))
    local accept_lang = trim(tostring(ctx.accept_language or get_header(headers, "Accept-Language") or ""))
    local sec_fetch_mode = trim(tostring(ctx.sec_fetch_mode or get_header(headers, "Sec-Fetch-Mode") or ""))
    local proto = tostring(ctx.protocol or vars.server_protocol or "")

    local ja4 = ctx.ja4
    if ja4 == nil then
        -- Prioritize trusted TLS ClientHello memory capture over server vars;
        -- ignore client-spoofable headers (vars.http_ssl_ja4 / X-SSL-JA4) unless explicitly opted in.
        if has_ja4 and ja4_mod and ja4_mod.get_captured_ja4 then
            ja4 = ja4_mod.get_captured_ja4({ ngx = n, shared_dict = ctx.shared_dict })
        end
        if ja4 == nil or ja4 == "" then
            ja4 = vars.ssl_ja4 or vars.wordyeah_ja4 or vars.ja4 or ""
        end
        if (ja4 == nil or ja4 == "") and ctx.trust_ja4_header == true then
            ja4 = vars.http_ssl_ja4 or get_header(headers, "X-SSL-JA4") or ""
        end
    end
    ja4 = trim(tostring(ja4 or ""))

    local remote_addr = tostring(ctx.remote_addr or vars.remote_addr or "")
    local markers = ctx.automation_markers or M.DEFAULT_AUTOMATION_MARKERS
    local has_auto = has_any_marker(ua, markers) or has_any_marker(sec_ch_ua, markers)
    local modern_browser = is_modern_browser_ua(ua, markers)

    if ua == "" then
        score = score + 25
        signals[#signals + 1] = "missing_ua"
    elseif has_auto then
        score = score + 40
        signals[#signals + 1] = "automation_ua"
    elseif ctx.verify_search_bots ~= false and has_bot_verify and bot_verify_mod and remote_addr ~= "" then
        local bv = bot_verify_mod.verify_search_bot(ua, remote_addr, M.ip_matches_cidr, ctx)
        if bv.spoofed then
            score = score + 50
            signals[#signals + 1] = "spoofed_search_bot"
        end
    end

    if ja4 ~= "" and (modern_browser or has_auto) and is_non_browser_ja4(ja4) then
        score = score + 40
        signals[#signals + 1] = "ja4_ua_mismatch"
    elseif ja4 == "" and modern_browser then
        local ssl_proto = lower(trim(tostring(ctx.ssl_protocol or vars.ssl_protocol or "")))
        if ssl_proto == "tlsv1.2" or ssl_proto == "tlsv1.1" or ssl_proto == "tlsv1" or ssl_proto == "sslv3" then
            score = score + 40
            signals[#signals + 1] = "tls_ua_mismatch"
        end
    end

    if modern_browser and (accept_lang == "" or sec_fetch_mode == "") then
        score = score + 20
        signals[#signals + 1] = "missing_browser_headers"
    end

    if proto == "HTTP/1.0" then
        score = score + 20
        signals[#signals + 1] = "http_1_0"
    end

    local asn_delta = EDGE_ASN_RISK_SCORES[asn_risk] or 0
    if asn_delta > 0 then
        score = score + asn_delta
        signals[#signals + 1] = "asn_" .. asn_risk
    end

    if score < 0 then score = 0 end
    if score > 100 then score = 100 end

    return {
        score = floor(score),
        asn_risk = asn_risk,
        signals = signals,
        agent_bypass = false,
    }
end

-- Computes L1.5 edge risk and injects upstream headers for wordyeah-captcha.
-- Strips any client-spoofed headers first. Never stores visitor PII.
function M.inject_risk_headers(opts)
    opts = opts or {}
    local n = get_ngx(opts)
    local result
    if opts.use_edge_risk == true or opts.ja4 ~= nil then
        result = M.compute_edge_risk(opts)
    else
        result = M.compute_risk(opts)
    end

    if n then
        if n.req then
            if n.req.clear_header then
                n.req.clear_header("X-WordYeah-Risk-Score")
                n.req.clear_header("X-WordYeah-ASN-Risk")
            end
            if n.req.set_header then
                n.req.set_header("X-WordYeah-Risk-Score", tostring(result.score))
                n.req.set_header("X-WordYeah-ASN-Risk", result.asn_risk)
            end
        end
        if type(n.var) == "table" then
            if n.var.wordyeah_risk_score ~= nil then
                n.var.wordyeah_risk_score = tostring(result.score)
            end
            if n.var.wordyeah_asn_risk ~= nil then
                n.var.wordyeah_asn_risk = result.asn_risk
            end
        end
    end

    return result
end

function M.inject_edge_risk_headers(opts)
    opts = opts or {}
    opts.use_edge_risk = true
    return M.inject_risk_headers(opts)
end

-- ============================================================================
-- Feature 2: Edge PoW Clearance Cookie Gate
-- ============================================================================

local function parse_cookies(cookie_header)
    local out = {}
    if type(cookie_header) ~= "string" or cookie_header == "" then
        return out
    end
    for pair in gmatch(cookie_header, "[^;]+") do
        local k, v = match(pair, "^%s*([^=%s]+)%s*=%s*(.-)%s*$")
        if k and v then
            out[k] = v
        end
    end
    return out
end

local function clamp_difficulty(d)
    d = tonumber(d) or 4
    d = floor(d)
    if d < 1 then d = 1 end
    if d > 6 then d = 6 end
    return d
end

function M.verify_pow(nonce, solution, difficulty)
    if type(nonce) ~= "string" or nonce == "" then
        return false
    end
    local sol_str
    if type(solution) == "number" then
        if solution ~= solution or solution == math.huge or solution == -math.huge
            or solution < 0 or solution ~= floor(solution) or solution > 9007199254740991 then
            return false
        end
        sol_str = format("%.0f", solution)
    elseif type(solution) == "string" then
        local trimmed = trim(solution)
        if not match(trimmed, "^%d+$") or #trimmed > 16 then
            return false
        end
        local sol_num = tonumber(trimmed)
        if not sol_num or sol_num ~= sol_num or sol_num == math.huge or sol_num < 0 or sol_num ~= floor(sol_num) then
            return false
        end
        sol_str = format("%.0f", sol_num)
    else
        return false
    end
    local diff = clamp_difficulty(difficulty)
    local digest = M.sha256_hex(nonce .. ":" .. sol_str)
    return sub(digest, 1, diff) == rep("0", diff)
end

local function clearance_payload(exp, nonce, binding)
    if binding and binding ~= "" then
        return tostring(exp) .. "." .. nonce .. "." .. binding
    end
    return tostring(exp) .. "." .. nonce
end

function M.sign_clearance_cookie(secret, exp, nonce, binding)
    local sig = M.hmac_sha256_hex(secret, clearance_payload(exp, nonce, binding))
    return tostring(exp) .. "." .. nonce .. "." .. sig
end

function M.verify_clearance_cookie(cookie_val, secret, now_ts, binding, max_ttl)
    if type(cookie_val) ~= "string" or type(secret) ~= "string" or secret == "" then
        return false, "invalid_args"
    end
    local exp_str, nonce, sig = match(cookie_val, "^(%d+)%.([a-fA-F0-9]+)%.([a-fA-F0-9]+)$")
    if not exp_str or not nonce or not sig then
        return false, "malformed"
    end
    if #sig ~= 64 or #nonce < 8 or #nonce > 64 then
        return false, "malformed"
    end
    local exp = tonumber(exp_str)
    if not exp or exp <= now_ts then
        return false, "expired"
    end
    if max_ttl and exp > (now_ts + max_ttl + 60) then
        return false, "excessive_ttl"
    end
    local expected = M.hmac_sha256_hex(secret, clearance_payload(exp_str, nonce, binding))
    if not M.constant_time_eq(expected, lower(sig)) then
        return false, "bad_signature"
    end
    return true, "ok"
end

local function challenge_payload(exp, nonce, difficulty, binding)
    return "pow:" .. tostring(exp) .. "." .. nonce .. "." .. tostring(difficulty) .. "." .. tostring(binding or "")
end

function M.sign_challenge_token(secret, exp, nonce, difficulty, binding)
    local diff = clamp_difficulty(difficulty)
    local sig = M.hmac_sha256_hex(secret, challenge_payload(exp, nonce, diff, binding))
    return tostring(exp) .. "." .. nonce .. "." .. tostring(diff) .. "." .. sig
end

function M.verify_challenge_token(token, secret, now_ts, difficulty, binding)
    if type(token) ~= "string" or type(secret) ~= "string" or secret == "" then
        return false, nil, "invalid_args", nil
    end
    local exp_str, nonce, diff_str, sig = match(token, "^(%d+)%.([a-fA-F0-9]+)%.(%d+)%.([a-fA-F0-9]+)$")
    local effective_diff
    if exp_str and nonce and diff_str and sig then
        effective_diff = clamp_difficulty(tonumber(diff_str))
        if tostring(effective_diff) ~= diff_str then
            return false, nil, "malformed", nil
        end
    else
        exp_str, nonce, sig = match(token, "^(%d+)%.([a-fA-F0-9]+)%.([a-fA-F0-9]+)$")
        effective_diff = clamp_difficulty(difficulty)
    end
    if not exp_str or not nonce or not sig or #sig ~= 64 then
        return false, nil, "malformed", nil
    end
    local exp = tonumber(exp_str)
    if not exp or exp <= now_ts then
        return false, nil, "expired", nil
    end
    local expected = M.hmac_sha256_hex(secret, challenge_payload(exp_str, nonce, effective_diff, binding))
    if not M.constant_time_eq(expected, lower(sig)) then
        return false, nil, "bad_signature", nil
    end
    return true, nonce, "ok", effective_diff
end

local function is_path_protected(uri, opts)
    if opts.under_attack then
        return true
    end
    local protected = opts.protected_paths
    if not protected or #protected == 0 then
        return true
    end
    local clean_uri = match(uri, "^([^?]+)") or uri
    for i = 1, #protected do
        local p = protected[i]
        if clean_uri == p or starts_with(clean_uri, p .. "/") then
            return true
        end
    end
    return false
end

local function has_traversal_or_encoded_dots(uri)
    local clean = match(uri, "^([^?#]+)") or uri
    local low = lower(clean)
    if find(low, "\\", 1, true) or find(low, "%5c", 1, true) or find(low, "%2e", 1, true) or find(low, "%00", 1, true) then
        return true
    end
    for seg in gmatch(clean, "[^/]+") do
        if seg == ".." or seg == "." then
            return true
        end
    end
    return false
end

local function match_bypass_prefix_strict(clean_uri, prefix)
    if type(prefix) ~= "string" or prefix == "" then
        return false
    end
    if sub(prefix, -1) == "/" then
        return starts_with(clean_uri, prefix)
    end
    return clean_uri == prefix or starts_with(clean_uri, prefix .. "/")
end

local function check_bypass(uri, remote_addr, ua, opts)
    local clean_uri = match(uri, "^([^?#]+)") or uri
    if not has_traversal_or_encoded_dots(clean_uri) then
        local ext_map = opts.bypass_extensions or M.DEFAULT_BYPASS_EXTENSIONS
        if has_bypass_extension(clean_uri, ext_map) then
            return true, "bypass_static_asset"
        end

        local prefixes = opts.bypass_prefixes or M.DEFAULT_BYPASS_PREFIXES
        for i = 1, #prefixes do
            if match_bypass_prefix_strict(clean_uri, prefixes[i]) then
                return true, "bypass_prefix"
            end
        end
    end

    if opts.whitelist_cidrs and remote_addr ~= "" then
        for i = 1, #opts.whitelist_cidrs do
            if M.ip_matches_cidr(remote_addr, opts.whitelist_cidrs[i]) then
                return true, "bypass_whitelist_ip"
            end
        end
    end

    if opts.allow_search_bots then
        if opts.verify_search_bots ~= false and has_bot_verify and bot_verify_mod and remote_addr ~= "" then
            local bv = bot_verify_mod.verify_search_bot(ua, remote_addr, M.ip_matches_cidr, opts)
            if bv.is_bot_ua then
                if bv.verified then
                    return true, "bypass_search_bot"
                end
                return false, "spoofed_search_bot"
            end
        else
            local bot_markers = opts.search_bot_markers or M.DEFAULT_SEARCH_BOT_MARKERS
            if has_any_marker(ua, bot_markers) then
                return true, "bypass_search_bot"
            end
        end
    end

    return false, nil
end

local function get_binding(vars, opts)
    if opts.bind_host == false then
        return ""
    end
    return lower(tostring(vars.host or ""))
end

local function escape_js_string(s)
    return (tostring(s or ""):gsub("\\", "\\\\"):gsub('"', '\\"'):gsub("<", "\\u003c"):gsub(">", "\\u003e"))
end

function M.render_interstitial_html(token, nonce, difficulty, pass_endpoint)
    local safe_token = escape_js_string(token)
    local safe_nonce = escape_js_string(nonce)
    local safe_endpoint = escape_js_string(pass_endpoint or "/_challenge/edge-pass")
    local diff = clamp_difficulty(difficulty)

    return concat({
        '<!doctype html>',
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        '<meta name="robots" content="noindex,nofollow">',
        '<title>Security Verification</title>',
        '<style>',
        'body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0}',
        '.card{max-width:420px;width:90%;padding:28px;border-radius:12px;background:#1e293b;border:1px solid #334155;text-align:center}',
        'h1{margin:0 0 10px;font-size:18px;font-weight:600}',
        'p{margin:0 0 18px;font-size:14px;color:#94a3b8;line-height:1.5}',
        '.bar{height:6px;background:#334155;border-radius:999px;overflow:hidden}',
        '.fill{height:100%;width:20%;background:#38bdf8;transition:width .2s ease}',
        '.st{margin-top:12px;font-size:12px;color:#cbd5e1}',
        '</style></head><body>',
        '<div class="card"><h1>Checking your browser</h1>',
        '<p>Automated edge protection is verifying this connection. You will be redirected automatically.</p>',
        '<div class="bar"><div class="fill" id="f"></div></div>',
        '<div class="st" id="s">Computing proof of work...</div>',
        '<noscript><p>JavaScript is required to complete verification.</p></noscript></div>',
        '<script>(async function(){',
        'var T="' .. safe_token .. '",N="' .. safe_nonce .. '",D=' .. tostring(diff) .. ',U="' .. safe_endpoint .. '";',
        'var f=document.getElementById("f"),s=document.getElementById("s");',
        'var enc=new TextEncoder(),prefix="0".repeat(D),n=0,batch=64;',
        'function toHex(buf){var a=new Uint8Array(buf),h="";for(var i=0;i<a.length;i++){h+=a[i].toString(16).padStart(2,"0");}return h;}',
        'async function solve(){',
        'if(!window.crypto||!window.crypto.subtle){s.textContent="HTTPS/WebCrypto required.";return;}',
        'while(true){',
        'var jobs=[];for(var i=0;i<batch;i++){var c=n+i;jobs.push(crypto.subtle.digest("SHA-256",enc.encode(N+":"+c)).then(function(b){return toHex(b);}));}',
        'var res=await Promise.all(jobs);',
        'for(var j=0;j<res.length;j++){if(res[j].startsWith(prefix)){return n+j;}}',
        'n+=batch;if(n%2048===0){f.style.width=Math.min(85,20+Math.floor(n/1024))+"%";}',
        '}}',
        'try{var sol=await solve();if(sol===undefined)return;',
        'f.style.width="92%";s.textContent="Verifying clearance...";',
        'var r=await fetch(U,{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:"token="+encodeURIComponent(T)+"&solution="+encodeURIComponent(String(sol))});',
        'if(r.ok){f.style.width="100%";s.textContent="Verified. Reloading...";window.location.reload();}',
        'else{s.textContent="Verification failed ("+r.status+"). Reloading...";setTimeout(function(){window.location.reload();},1500);}',
        '}catch(e){s.textContent="Verification error. Please reload.";}',
        '})();</script></body></html>',
    }, "\n")
end

-- Enforces Edge PoW Clearance Cookie Gate on protected requests.
function M.enforce_edge_clearance(opts)
    opts = opts or {}
    local n = get_ngx(opts)
    local vars = (n and n.var) or {}
    local headers = {}
    if n and n.req and n.req.get_headers then
        headers = n.req.get_headers(100) or {}
    end

    local uri = tostring(vars.uri or vars.request_uri or "/")
    local remote_addr = tostring(vars.remote_addr or "")
    local ua = get_header(headers, "User-Agent")

    -- 1. Check safe bypasses first (static assets, well-known, health, whitelist, bots).
    local bypassed, bypass_reason = check_bypass(uri, remote_addr, ua, opts)
    if bypassed then
        return { allowed = true, reason = bypass_reason }
    end

    -- 1b. Pass cryptographically verified AI Agent credentials (opt-in via
    --     allow_agent_pass=true plus verify_agent / agent_verify_subrequest)
    --     without trapping verified non-browser agents behind the HTML PoW interstitial.
    if opts.allow_agent_pass == true then
        local is_agent, agent_method = M.detect_agent_auth(headers, opts)
        if is_agent then
            return {
                allowed = true,
                reason = (agent_method == "rfc9421") and "bypass_rfc9421_signature" or "bypass_agent_passport",
                auth_method = agent_method,
            }
        end
    end

    -- 2. Check whether this path is under protection.
    if not is_path_protected(uri, opts) then
        return { allowed = true, reason = "unprotected_path" }
    end

    -- 2a. Fast-path clearance cookie verification BEFORE risk scoring (~0.05ms)
    --     so already-cleared visitors never pay JA4/rDNS/risk scoring overhead.
    local secret = opts.secret
    local cookie_name = opts.cookie_name or "wy_edge_clearance"
    local cookie_val = vars["cookie_" .. cookie_name]
    if not cookie_val or cookie_val == "" then
        local cookies = parse_cookies(get_header(headers, "Cookie"))
        cookie_val = cookies[cookie_name]
    end
    local now = now_sec(n)
    local binding = get_binding(vars, opts)
    local clearance_ttl = tonumber(opts.clearance_ttl) or 1800

    if type(secret) == "string" and secret ~= "" and cookie_val and cookie_val ~= "" then
        local ok = M.verify_clearance_cookie(cookie_val, secret, now, binding, clearance_ttl)
        if ok then
            return { allowed = true, reason = "valid_clearance" }
        end
    end

    -- 2b. Risk-driven gate mode: zero friction for low-risk human browsers;
    --     only high-risk traffic or under_attack escalates to dynamic-difficulty PoW.
    local dynamic_diff = nil
    local risk_result = nil
    if opts.risk_driven == true then
        risk_result = M.compute_edge_risk({
            ngx = n,
            headers = headers,
            var = vars,
            ua = ua,
            remote_addr = remote_addr,
            ja4 = opts.ja4,
            trust_ja4_header = opts.trust_ja4_header,
            asn = opts.asn,
            asn_risk = opts.asn_risk,
            asn_var = opts.asn_var,
            asn_risk_map = opts.asn_risk_map,
            datacenter_asns = opts.datacenter_asns,
            shared_dict = opts.shared_dict,
            verify_search_bots = opts.verify_search_bots,
            bot_cidrs = opts.bot_cidrs,
            verify_rdns = opts.verify_rdns,
            allow_agent_pass = false,
        })
        local threshold = tonumber(opts.challenge_threshold) or 35
        if not opts.under_attack and risk_result.score < threshold then
            return { allowed = true, reason = "low_risk_pass", risk = risk_result }
        end
        local base_diff = clamp_difficulty(opts.pow_difficulty or 4)
        if risk_result.score >= 90 then
            dynamic_diff = clamp_difficulty(base_diff + 2)
        elseif risk_result.score >= 70 or opts.under_attack then
            dynamic_diff = clamp_difficulty(base_diff + 1)
        else
            dynamic_diff = base_diff
        end
    end

    -- 3. Strict Fail-Open Guard: shared dict & HMAC secret must be configured.
    local dict_name = opts.shared_dict or "wordyeah_edge"
    local shared_dict = n and n.shared and n.shared[dict_name]
    if not shared_dict then
        log_msg(n, "WARN", "lua_shared_dict '" .. tostring(dict_name) .. "' is not configured; failing open")
        return { allowed = true, reason = "fail_open_no_shared_dict" }
    end

    if type(secret) ~= "string" or secret == "" then
        log_msg(n, "WARN", "edge shield HMAC secret is not configured; failing open")
        return { allowed = true, reason = "fail_open_no_secret" }
    end

    -- 4. Cookie missing/expired/invalid: issue self-contained PoW interstitial.
    local difficulty = dynamic_diff or clamp_difficulty(opts.pow_difficulty or 4)
    local challenge_ttl = tonumber(opts.challenge_ttl) or 120
    local challenge_exp = now + challenge_ttl
    local challenge_nonce = generate_nonce(n, 16)
    local token = M.sign_challenge_token(secret, challenge_exp, challenge_nonce, difficulty, binding)
    local pass_endpoint = opts.pass_endpoint or "/_challenge/edge-pass"
    local status_code = tonumber(opts.challenge_status) or 202
    if status_code ~= 202 and status_code ~= 429 and status_code ~= 503 then
        status_code = 202
    end

    local html = M.render_interstitial_html(token, challenge_nonce, difficulty, pass_endpoint)

    if n then
        n.status = status_code
        if n.header then
            n.header["Content-Type"] = "text/html; charset=utf-8"
            n.header["Cache-Control"] = "no-store, no-cache, must-revalidate"
            n.header["Pragma"] = "no-cache"
            n.header["X-WordYeah-Edge-Shield"] = "challenge"
            if status_code == 429 or status_code == 503 then
                n.header["Retry-After"] = "3"
            end
        end
        if n.say then
            n.say(html)
        end
        if n.exit then
            return n.exit(status_code)
        end
    end

    return {
        allowed = false,
        reason = "challenge_issued",
        status = status_code,
        difficulty = difficulty,
        risk = risk_result,
        token = token,
        nonce = challenge_nonce,
        html = html,
    }
end

local function url_decode(s)
    if type(s) ~= "string" then return "" end
    s = s:gsub("+", " ")
    s = s:gsub("%%(%x%x)", function(hex)
        return char(tonumber(hex, 16))
    end)
    return s
end

local function parse_pass_body(body)
    if type(body) ~= "string" or body == "" then
        return nil, nil
    end
    local token, solution
    -- Try form-urlencoded first (zero external dependencies)
    for k, v in gmatch(body, "([^&=]+)=([^&]*)") do
        local dk = url_decode(k)
        if dk == "token" then
            token = url_decode(v)
        elseif dk == "solution" then
            solution = url_decode(v)
        end
    end
    if token and solution then
        return token, solution
    end
    -- Fallback simple JSON extraction for {"token":"...","solution":123}
    token = match(body, '"token"%s*:%s*"([^"]+)"')
    solution = match(body, '"solution"%s*:%s*"?(%d+)"?')
    return token, solution
end

-- Endpoint handler for POST /_challenge/edge-pass.
-- Verifies signed challenge token, single-use replay guard, and SHA-256 PoW,
-- then mints the signed wy_edge_clearance cookie.
function M.handle_edge_pass(opts)
    opts = opts or {}
    local n = get_ngx(opts)
    local vars = (n and n.var) or {}

    local function send_json(status, body_str, extra_headers)
        if n then
            n.status = status
            if n.header then
                n.header["Content-Type"] = "application/json; charset=utf-8"
                n.header["Cache-Control"] = "no-store"
                if extra_headers then
                    for k, v in pairs(extra_headers) do
                        n.header[k] = v
                    end
                end
            end
            if n.say then n.say(body_str) end
            if n.exit then return n.exit(status) end
        end
        return { ok = (status == 200), status = status, body = body_str, headers = extra_headers }
    end

    local method = (n and n.req and n.req.get_method and n.req.get_method()) or vars.request_method or "POST"
    if method ~= "POST" then
        return send_json(405, '{"ok":false,"error":"method_not_allowed"}')
    end

    local secret = opts.secret
    if type(secret) ~= "string" or secret == "" then
        log_msg(n, "WARN", "handle_edge_pass called without HMAC secret")
        return send_json(503, '{"ok":false,"error":"shield_unconfigured"}')
    end

    local body = opts.raw_body
    if body == nil and n and n.req then
        if n.req.read_body then n.req.read_body() end
        if n.req.get_body_data then body = n.req.get_body_data() end
    end

    local token, solution = parse_pass_body(body)
    if not token or not solution then
        return send_json(400, '{"ok":false,"error":"missing_parameters"}')
    end

    local now = now_sec(n)
    local difficulty = clamp_difficulty(opts.pow_difficulty or 4)
    local binding = get_binding(vars, opts)

    local tok_ok, ch_nonce, tok_err, tok_diff = M.verify_challenge_token(token, secret, now, difficulty, binding)
    if not tok_ok then
        return send_json(403, '{"ok":false,"error":"invalid_token_' .. tostring(tok_err) .. '"}')
    end

    local verify_diff = tok_diff or difficulty
    if not M.verify_pow(ch_nonce, solution, verify_diff) then
        return send_json(403, '{"ok":false,"error":"invalid_pow"}')
    end

    -- Single-use replay check via lua_shared_dict (fail closed on any dict error).
    local dict_name = opts.shared_dict or "wordyeah_edge"
    local shared_dict = n and n.shared and n.shared[dict_name]
    local challenge_ttl = tonumber(opts.challenge_ttl) or 120
    if not shared_dict or not shared_dict.add then
        log_msg(n, "ERR", "lua_shared_dict '" .. tostring(dict_name) .. "' unavailable in handle_edge_pass; failing closed")
        return send_json(503, '{"ok":false,"error":"replay_store_unavailable"}')
    end
    local ok_call, added, err = pcall(shared_dict.add, shared_dict, "used:" .. ch_nonce, true, challenge_ttl)
    if not ok_call then
        log_msg(n, "ERR", "lua_shared_dict add threw error: " .. tostring(added))
        return send_json(503, '{"ok":false,"error":"replay_store_error"}')
    end
    if not added or err ~= nil then
        if err == "exists" then
            return send_json(403, '{"ok":false,"error":"challenge_replayed"}')
        end
        log_msg(n, "ERR", "lua_shared_dict add failed: " .. tostring(err))
        return send_json(503, '{"ok":false,"error":"replay_store_error"}')
    end

    -- Mint signed wy_edge_clearance cookie.
    local cookie_name = opts.cookie_name or "wy_edge_clearance"
    local clearance_ttl = tonumber(opts.clearance_ttl) or 1800
    local exp = now + clearance_ttl
    local clear_nonce = generate_nonce(n, 12)
    local cookie_val = M.sign_clearance_cookie(secret, exp, clear_nonce, binding)

    local is_https = (vars.scheme == "https") or (opts.secure_cookie == true)
    local cookie_parts = {
        cookie_name .. "=" .. cookie_val,
        "Path=/",
        "Max-Age=" .. tostring(clearance_ttl),
        "HttpOnly",
        "SameSite=Lax",
    }
    if is_https then
        cookie_parts[#cookie_parts + 1] = "Secure"
    end
    local set_cookie = concat(cookie_parts, "; ")

    return send_json(200, '{"ok":true}', { ["Set-Cookie"] = set_cookie })
end

return M
