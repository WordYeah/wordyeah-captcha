-- WordYeah Edge Shield: Static Honeypot Trap -> /internal/v1/risk/feedback
-- Zero AI-slop pages, zero SEO pollution, zero visitor PII (only /24 or /64 subnet prefix).
-- Compatible with OpenResty LuaJIT 2.1 (raw cosocket HTTP) and standard Lua 5.1 - 5.4.

local M = {
    _VERSION = "0.2.0",
}

local match = string.match
local format = string.format
local lower = string.lower
local find = string.find

local has_bot_verify, bot_verify_mod = pcall(require, "wordyeah_bot_verify")

local function valid_ipv4_octets(a, b, c, d)
    local na, nb, nc, nd = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
    if na and nb and nc and nd and na <= 255 and nb <= 255 and nc <= 255 and nd <= 255 then
        return na, nb, nc, nd
    end
    return nil
end

local function parse_hex_side(part)
    local out = {}
    if part == "" then return out end
    if part:sub(1, 1) == ":" or part:sub(-1) == ":" then
        return nil
    end
    for h in part:gmatch("[^:]+") do
        if #h < 1 or #h > 4 or not match(h, "^[0-9a-f]+$") then
            return nil
        end
        out[#out + 1] = h
    end
    return out
end

-- Convert client IP into coarse /24 (IPv4) or /64 (IPv6) subnet prefix.
-- IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) are normalized to IPv4 /24.
function M.ip_to_feedback_prefix(ip)
    if type(ip) ~= "string" then
        return nil
    end
    local clean = lower((ip:gsub("^%s+", ""):gsub("%s+$", "")))
    clean = clean:gsub("^%[", ""):gsub("%]$", "")

    local a, b, c, d = match(clean, "^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if a then
        local na, nb, nc = valid_ipv4_octets(a, b, c, d)
        if na then
            return format("%d.%d.%d.0/24", na, nb, nc)
        end
        return nil
    end

    if not find(clean, ":", 1, true) then
        return nil
    end
    if find(clean, ":::", 1, true) then
        return nil
    end

    -- Normalize IPv4-mapped IPv6 forms (e.g. ::ffff:203.0.113.42 or 0:0:0:0:0:ffff:203.0.113.42).
    local ma, mb, mc, md = match(clean, "^::ffff:(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not ma then
        ma, mb, mc, md = match(clean, "^0+:0+:0+:0+:0+:ffff:(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    end
    if ma then
        local na, nb, nc = valid_ipv4_octets(ma, mb, mc, md)
        if na then
            return format("%d.%d.%d.0/24", na, nb, nc)
        end
        return nil
    end

    local dcolon_s, dcolon_e = find(clean, "::", 1, true)
    if dcolon_s and find(clean, "::", dcolon_e + 1, true) then
        return nil
    end

    local full = {}
    if dcolon_s then
        local lp = parse_hex_side(clean:sub(1, dcolon_s - 1))
        local rp = parse_hex_side(clean:sub(dcolon_e + 1))
        if not lp or not rp then return nil end
        local fill = 8 - #lp - #rp
        if fill < 1 then return nil end
        for i = 1, #lp do full[#full + 1] = lp[i] end
        for _ = 1, fill do full[#full + 1] = "0" end
        for i = 1, #rp do full[#full + 1] = rp[i] end
    else
        local parts = parse_hex_side(clean)
        if not parts or #parts ~= 8 then return nil end
        full = parts
    end

    -- Also normalize hex-encoded IPv4-mapped IPv6 (0:0:0:0:0:ffff:XXYY:ZZWW) to IPv4 /24.
    if tonumber(full[1], 16) == 0 and tonumber(full[2], 16) == 0 and tonumber(full[3], 16) == 0
        and tonumber(full[4], 16) == 0 and tonumber(full[5], 16) == 0 and tonumber(full[6], 16) == 0xffff then
        local hi = tonumber(full[7], 16)
        local lo = tonumber(full[8], 16)
        local na = math.floor(hi / 256)
        local nb = hi % 256
        local nc = math.floor(lo / 256)
        return format("%d.%d.%d.0/24", na, nb, nc)
    end

    return format("%s:%s:%s:%s::/64", full[1], full[2], full[3], full[4])
end

-- Build a signed POST /internal/v1/risk/feedback request matching wordyeah-captcha's
-- controlplane.VerifySignature contract ("X-WordYeah-Signature: sha256=<hmac_hex>").
function M.build_feedback_request(ip, hmac_secret, hmac_fn, opts)
    opts = opts or {}
    if type(hmac_secret) ~= "string" or hmac_secret == "" or type(hmac_fn) ~= "function" then
        return nil, "missing_hmac_secret"
    end
    local prefix = M.ip_to_feedback_prefix(ip)
    if not prefix then
        return nil, "invalid_ip"
    end

    local severity = lower(tostring(opts.severity or "high"))
    if severity ~= "low" and severity ~= "medium" and severity ~= "high" then
        severity = "high"
    end
    local ttl = tonumber(opts.ttl_seconds) or 1800
    if ttl < 60 then ttl = 60 end
    if ttl > 86400 then ttl = 86400 end
    local reason = tostring(opts.reason or opts.source or "edge_honeypot"):gsub('[^%w%-%._:]', '')

    local body = format(
        '{"prefix":"%s","reason":"%s","severity":"%s","ttl_seconds":%d}',
        prefix, reason, severity, math.floor(ttl)
    )
    local sig = "sha256=" .. hmac_fn(hmac_secret, body)

    return {
        host = opts.feedback_host or "127.0.0.1",
        port = tonumber(opts.feedback_port) or 16091,
        path = opts.feedback_path or "/internal/v1/risk/feedback",
        prefix = prefix,
        body = body,
        headers = {
            ["Content-Type"] = "application/json",
            ["X-WordYeah-Signature"] = sig,
        },
    }, nil
end

local function send_raw_cosocket(req, n)
    if not n or not n.socket or not n.socket.tcp then
        return false, "no_cosocket"
    end
    local sock = n.socket.tcp()
    if not sock then
        return false, "socket_create_failed"
    end
    sock:settimeout(1500)
    local ok, err = sock:connect(req.host, req.port)
    if not ok then
        return false, err
    end
    local host_hdr = tostring(req.host or "")
    if find(host_hdr, ":", 1, true) and not match(host_hdr, "^%[.*%]$") then
        host_hdr = "[" .. host_hdr .. "]"
    end
    local raw = format(
        "POST %s HTTP/1.1\r\nHost: %s:%d\r\nContent-Type: application/json\r\nX-WordYeah-Signature: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
        req.path, host_hdr, req.port, req.headers["X-WordYeah-Signature"], #req.body, req.body
    )
    local bytes, serr = sock:send(raw)
    if not bytes then
        sock:close()
        return false, serr
    end
    local status_line, rerr = sock:receive("*l")
    sock:close()
    if not status_line then
        return false, rerr or "empty_response"
    end
    local status_code = tonumber(match(status_line, "^HTTP/%d+%.%d+%s+(%d+)"))
    if not status_code or status_code < 200 or status_code >= 300 then
        return false, "http_" .. tostring(status_code or "invalid")
    end
    return true, nil
end

M._send_raw_cosocket = send_raw_cosocket

-- Handle a request to a robots.txt-disallowed invisible nofollow honeypot route.
-- Responds cleanly with HTTP 404/410 and asynchronously reports the subnet prefix.
function M.handle_trap(opts)
    opts = opts or {}
    local n = opts.ngx or _G.ngx
    local vars = (n and n.var) or {}
    local remote_addr = tostring(opts.remote_addr or vars.remote_addr or "")
    local ua = opts.user_agent or opts.ua
    if ua == nil then
        local hdrs = (n and n.req and n.req.get_headers and n.req.get_headers(100)) or {}
        ua = hdrs["User-Agent"] or hdrs["user-agent"] or vars.http_user_agent or ""
        if type(ua) == "table" then ua = ua[1] or "" end
    end
    ua = tostring(ua or "")

    local shield = opts.shield
    if not shield then
        local ok_s, mod = pcall(require, "wordyeah_edge_shield")
        if ok_s then shield = mod end
    end

    local feedback_sent = false
    local req = nil

    -- Never penalize explicitly whitelisted internal CIDRs.
    local is_whitelisted = false
    if opts.whitelist_cidrs and shield and shield.ip_matches_cidr and remote_addr ~= "" then
        for i = 1, #opts.whitelist_cidrs do
            if shield.ip_matches_cidr(remote_addr, opts.whitelist_cidrs[i]) then
                is_whitelisted = true
                break
            end
        end
    end

    -- Never penalize verified legitimate search-engine crawlers.
    local is_verified_bot = false
    if not is_whitelisted and opts.exempt_search_bots ~= false and has_bot_verify and bot_verify_mod and remote_addr ~= "" and ua ~= "" then
        local match_fn = (shield and shield.ip_matches_cidr) or bot_verify_mod.ip_matches_cidr
        local bv = bot_verify_mod.verify_search_bot(ua, remote_addr, match_fn, opts)
        if bv and bv.verified then
            is_verified_bot = true
        end
    end

    if not is_whitelisted and not is_verified_bot and shield and shield.hmac_sha256_hex and opts.feedback_hmac_secret then
        req = M.build_feedback_request(remote_addr, opts.feedback_hmac_secret, shield.hmac_sha256_hex, opts)
        if req then
            if type(opts.send_feedback) == "function" then
                pcall(opts.send_feedback, req)
                feedback_sent = true
            elseif n and n.timer and n.timer.at then
                local ok_t = pcall(n.timer.at, 0, function(premature)
                    if not premature then
                        send_raw_cosocket(req, n)
                    end
                end)
                feedback_sent = ok_t == true
            end
        end
    end

    local status_code = tonumber(opts.status) or 404
    if status_code ~= 404 and status_code ~= 410 then
        status_code = 404
    end

    if n then
        n.status = status_code
        if n.header then
            n.header["Content-Type"] = "text/plain; charset=utf-8"
            n.header["Cache-Control"] = "no-store"
            n.header["X-Robots-Tag"] = "noindex, nofollow"
        end
        if n.say then n.say("Not Found") end
        if n.exit then return n.exit(status_code) end
    end

    return {
        status = status_code,
        whitelisted = is_whitelisted,
        verified_bot = is_verified_bot,
        feedback_sent = feedback_sent,
        feedback_request = req,
    }
end

return M
