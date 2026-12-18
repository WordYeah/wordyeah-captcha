-- WordYeah Edge Shield: Pure-Lua Open-Source Core JA4 & JA4H Fingerprinter
-- Compatible with OpenResty >= 1.29.2.1 (LuaJIT 2.1) and standard Lua 5.1 - 5.4.
-- Implements the open-source core JA4 specification without commercial JA4+ databases.
-- Zero visitor PII storage; stores per-connection JA4 in lua_shared_dict keyed only by connection ID.

local M = {
    _VERSION = "0.2.0",
}

local byte = string.byte
local format = string.format
local lower = string.lower
local sub = string.sub
local concat = table.concat
local sort = table.sort

-- RFC 8701 TLS GREASE values (0x?a?a where hi == lo and low nibble == 0xa)
local function is_grease(val)
    if type(val) ~= "number" then
        return false
    end
    local lo = val % 256
    local hi = (val - lo) / 256
    return hi == lo and (lo % 16) == 10
end

local TLS_VERSION_MAP = {
    [0x0304] = "13",
    [0x0303] = "12",
    [0x0302] = "11",
    [0x0301] = "10",
    [0x0300] = "s3",
    [0x0002] = "s2",
    [0xfeff] = "d1",
    [0xfefd] = "d2",
    [0xfefc] = "d3",
}

-- Explicit monotonicity rank because DTLS wire versions are bitwise-inverted
-- (DTLS 1.0 = 0xfeff > DTLS 1.2 = 0xfefd > DTLS 1.3 = 0xfefc).
local TLS_VERSION_RANK = {
    [0x0304] = 13,
    [0x0303] = 12,
    [0x0302] = 11,
    [0x0301] = 10,
    [0x0300] = 3,
    [0x0002] = 2,
    [0xfefc] = 13,
    [0xfefd] = 12,
    [0xfeff] = 10,
}

local function resolve_tls_version(versions, fallback_ver)
    local best_num = nil
    local best_rank = -1
    if type(versions) == "table" then
        for i = 1, #versions do
            local v = versions[i]
            local rank = type(v) == "number" and not is_grease(v) and TLS_VERSION_RANK[v] or nil
            if rank and rank > best_rank then
                best_rank = rank
                best_num = v
            end
        end
    end
    if best_num and TLS_VERSION_MAP[best_num] then
        return TLS_VERSION_MAP[best_num]
    end
    if type(fallback_ver) == "number" and TLS_VERSION_MAP[fallback_ver] then
        return TLS_VERSION_MAP[fallback_ver]
    end
    if type(fallback_ver) == "string" and #fallback_ver == 2 then
        return lower(fallback_ver)
    end
    return "00"
end

-- Parse first ALPN protocol from raw TLS extension 16 (ALPN) wire bytes:
-- 2-byte list length, followed by 1-byte proto length + proto ASCII bytes.
function M.parse_first_alpn(raw_ext)
    if type(raw_ext) ~= "string" or #raw_ext < 4 then
        return ""
    end
    local first_len = byte(raw_ext, 3)
    if not first_len or first_len == 0 or (3 + first_len) > #raw_ext then
        return ""
    end
    return sub(raw_ext, 4, 3 + first_len)
end

-- Parse signature algorithms (uint16 list) from raw TLS extension 13 wire bytes.
function M.parse_sig_algs(raw_ext)
    local out = {}
    if type(raw_ext) ~= "string" or #raw_ext < 4 then
        return out
    end
    local list_len = byte(raw_ext, 1) * 256 + byte(raw_ext, 2)
    local limit = 2 + list_len
    if limit > #raw_ext then
        limit = #raw_ext
    end
    local pos = 3
    while pos + 1 <= limit do
        local v = byte(raw_ext, pos) * 256 + byte(raw_ext, pos + 1)
        if not is_grease(v) then
            out[#out + 1] = format("%04x", v)
        end
        pos = pos + 2
    end
    return out
end

local function format_alpn_2char(proto)
    if type(proto) ~= "string" or proto == "" then
        return "00"
    end
    local first = sub(proto, 1, 1)
    local last = sub(proto, -1, -1)
    local b1, b2 = byte(first), byte(last)
    local function is_alnum(b)
        return (b >= 48 and b <= 57) or (b >= 65 and b <= 90) or (b >= 97 and b <= 122)
    end
    if is_alnum(b1) and is_alnum(b2) then
        return first .. last
    end
    return format("%02x", b1)
end

local function is_ip_literal(sni)
    if type(sni) ~= "string" or sni == "" then
        return true
    end
    if sni:match("^%d+%.%d+%.%d+%.%d+$") or sni:find(":", 1, true) then
        return true
    end
    return false
end

local function clamp_2digit(n)
    if n < 0 then return "00" end
    if n > 99 then return "99" end
    return format("%02d", n)
end

-- Compute open-source core JA4 string from structured ClientHello fields.
-- sha256_hex_fn must return lowercase 64-char SHA-256 hex digest.
function M.compute_ja4(ch, sha256_hex_fn)
    ch = ch or {}
    local proto = ch.protocol or "t"
    if proto ~= "t" and proto ~= "q" and proto ~= "d" then
        proto = "t"
    end

    local ver = resolve_tls_version(ch.supported_versions, ch.tls_version)
    local sni_flag = (ch.sni and ch.sni ~= "" and not is_ip_literal(ch.sni)) and "d" or "i"

    local ciphers_hex = {}
    if type(ch.ciphers) == "table" then
        for i = 1, #ch.ciphers do
            local c = ch.ciphers[i]
            if type(c) == "number" and not is_grease(c) then
                ciphers_hex[#ciphers_hex + 1] = format("%04x", c)
            end
        end
    end

    local ext_total = 0
    local exts_for_hash = {}
    if type(ch.extensions) == "table" then
        for i = 1, #ch.extensions do
            local e = ch.extensions[i]
            if type(e) == "number" and not is_grease(e) then
                ext_total = ext_total + 1
                -- Core JA4 excludes SNI (0x0000) and ALPN (0x0010) from section c hash.
                if e ~= 0x0000 and e ~= 0x0010 then
                    exts_for_hash[#exts_for_hash + 1] = format("%04x", e)
                end
            end
        end
    end

    local alpn_2 = format_alpn_2char(ch.alpn or "")
    local sec_a = proto .. ver .. sni_flag .. clamp_2digit(#ciphers_hex) .. clamp_2digit(ext_total) .. alpn_2

    local sec_b = "000000000000"
    if #ciphers_hex > 0 and type(sha256_hex_fn) == "function" then
        sort(ciphers_hex)
        sec_b = sub(sha256_hex_fn(concat(ciphers_hex, ",")), 1, 12)
    end

    local sec_c = "000000000000"
    if #exts_for_hash > 0 and type(sha256_hex_fn) == "function" then
        sort(exts_for_hash)
        local ext_str = concat(exts_for_hash, ",")
        if type(ch.sig_algs) == "table" and #ch.sig_algs > 0 then
            ext_str = ext_str .. "_" .. concat(ch.sig_algs, ",")
        end
        sec_c = sub(sha256_hex_fn(ext_str), 1, 12)
    end

    return sec_a .. "_" .. sec_b .. "_" .. sec_c
end

-- Compute lightweight JA4H prefix (method + HTTP ver + cookie/referer + header count + lang).
function M.compute_ja4h_prefix(method, http_proto, headers)
    headers = headers or {}
    local m = lower(sub(tostring(method or "ge"), 1, 2))
    if #m < 2 then m = "xx" end

    local pv = "11"
    local pstr = tostring(http_proto or "")
    if pstr:find("3", 1, true) then pv = "30"
    elseif pstr:find("2", 1, true) then pv = "20"
    elseif pstr:find("1.0", 1, true) then pv = "10" end

    local has_cookie = "n"
    local has_referer = "n"
    local lang = "0000"
    local count = 0

    for k, v in pairs(headers) do
        local lk = lower(tostring(k))
        local first_val = (type(v) == "table") and v[1] or v
        if lk == "cookie" and first_val ~= nil and tostring(first_val) ~= "" then
            has_cookie = "c"
        elseif lk == "referer" and first_val ~= nil and tostring(first_val) ~= "" then
            has_referer = "r"
        else
            if lk == "accept-language" and type(first_val) == "string" and first_val ~= "" then
                local clean = lower(first_val:gsub("[^a-zA-Z]", ""))
                if #clean >= 4 then lang = sub(clean, 1, 4)
                elseif #clean > 0 then lang = clean .. string.rep("0", 4 - #clean) end
            end
            if sub(lk, 1, 1) ~= ":" then
                count = count + 1
            end
        end
    end

    return m .. pv .. has_cookie .. has_referer .. clamp_2digit(count) .. lang
end

local function resolve_conn_key(n)
    local ok_ssl, ssl_mod = pcall(require, "ngx.ssl")
    if ok_ssl and ssl_mod and ssl_mod.get_req_ssl_pointer then
        local ok_p, ptr = pcall(ssl_mod.get_req_ssl_pointer)
        if ok_p and ptr ~= nil then
            local pid = 0
            if n and n.worker and n.worker.pid then
                local ok_w, w = pcall(n.worker.pid)
                if ok_w and w then pid = w end
            end
            return "ja4:p:" .. tostring(pid) .. ":" .. tostring(ptr)
        end
    end
    if n and n.var then
        local ok_v, cid = pcall(function() return n.var.connection end)
        if ok_v and cid and cid ~= "" then
            return "ja4:c:" .. tostring(cid)
        end
    end
    return nil
end

-- Capture live TLS JA4 inside OpenResty ssl_client_hello_by_lua_block (>= 1.29.2.1).
-- Fails open silently on older OpenResty builds or missing FFI.
function M.capture_ja4(opts)
    opts = opts or {}
    local n = opts.ngx or _G.ngx
    local sha256_hex_fn = opts.sha256_hex
    if type(sha256_hex_fn) ~= "function" then
        local ok_s, shield = pcall(require, "wordyeah_edge_shield")
        if ok_s and shield and shield.sha256_hex then
            sha256_hex_fn = shield.sha256_hex
        end
    end
    if type(sha256_hex_fn) ~= "function" then
        return nil, "no_sha256"
    end

    local ok_ch, ch_mod = pcall(require, "ngx.ssl.clienthello")
    if not ok_ch or not ch_mod or not ch_mod.get_client_hello_ciphers then
        return nil, "clienthello_unavailable"
    end

    local ok_run, ja4 = pcall(function()
        local sni = ch_mod.get_client_hello_server_name()
        local versions = ch_mod.get_supported_versions()
        local ciphers = ch_mod.get_client_hello_ciphers()
        local exts = ch_mod.get_client_hello_ext_present()
        local raw_alpn = ch_mod.get_client_hello_ext and ch_mod.get_client_hello_ext(16) or nil
        local raw_sig = ch_mod.get_client_hello_ext and ch_mod.get_client_hello_ext(13) or nil

        return M.compute_ja4({
            protocol = "t",
            supported_versions = versions,
            tls_version = 0x0303,
            sni = sni,
            ciphers = ciphers,
            extensions = exts,
            alpn = M.parse_first_alpn(raw_alpn),
            sig_algs = M.parse_sig_algs(raw_sig),
        }, sha256_hex_fn)
    end)

    if not ok_run or type(ja4) ~= "string" or ja4 == "" then
        return nil, "capture_failed"
    end

    if n then
        pcall(function()
            if n.ctx then
                n.ctx.wordyeah_ja4 = ja4
            end
        end)
        local dict_name = opts.shared_dict or "wordyeah_edge"
        local dict = n.shared and n.shared[dict_name]
        local key = resolve_conn_key(n)
        if dict and dict.set and key then
            pcall(dict.set, dict, key, ja4, tonumber(opts.ttl) or 600)
        end
    end

    return ja4, nil
end

-- Retrieve captured JA4 in access_by_lua_block for the current connection.
function M.get_captured_ja4(opts)
    opts = opts or {}
    local n = opts.ngx or _G.ngx
    if not n then
        return ""
    end
    local ok_ctx, ctx_val = pcall(function()
        return n.ctx and n.ctx.wordyeah_ja4 or ""
    end)
    if ok_ctx and type(ctx_val) == "string" and ctx_val ~= "" then
        return ctx_val
    end
    local dict_name = opts.shared_dict or "wordyeah_edge"
    local dict = n.shared and n.shared[dict_name]
    local key = resolve_conn_key(n)
    if dict and dict.get and key then
        local ok, val = pcall(dict.get, dict, key)
        if ok and type(val) == "string" and val ~= "" then
            return val
        end
    end
    return ""
end

return M
