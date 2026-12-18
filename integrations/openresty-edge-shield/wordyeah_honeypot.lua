-- WordYeah Edge Shield: Static Honeypot Trap -> /internal/v1/risk/feedback
-- Zero AI-slop pages, zero SEO pollution, zero visitor PII (only /24 or /64 subnet prefix).
-- Compatible with OpenResty LuaJIT 2.1 (raw cosocket HTTP) and standard Lua 5.1 - 5.4.

local M = {
    _VERSION = "0.2.0",
}

local match = string.match
local format = string.format
local lower = string.lower

-- Convert client IP into coarse /24 (IPv4) or /64 (IPv6) subnet prefix.
function M.ip_to_feedback_prefix(ip)
    if type(ip) ~= "string" then
        return nil
    end
    local a, b, c, d = match(ip, "^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if a and b and c and d then
        local na, nb, nc, nd = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
        if na <= 255 and nb <= 255 and nc <= 255 and nd <= 255 then
            return format("%d.%d.%d.0/24", na, nb, nc)
        end
        return nil
    end
    -- Basic IPv6 /64 normalization (first 4 hextets when uncompressed or expanded)
    if ip:find(":", 1, true) then
        local clean = lower(ip:gsub("^%[", ""):gsub("%]$", ""))
        if clean:find("::", 1, true) then
            local left, right = match(clean, "^(.*)::(.*)$")
            local lp, rp = {}, {}
            if left and left ~= "" then
                for h in left:gmatch("[^:]+") do lp[#lp + 1] = h end
            end
            if right and right ~= "" then
                for h in right:gmatch("[^:]+") do rp[#rp + 1] = h end
            end
            local fill = 8 - #lp - #rp
            if fill < 1 then return nil end
            local full = {}
            for i = 1, #lp do full[#full + 1] = lp[i] end
            for _ = 1, fill do full[#full + 1] = "0" end
            for i = 1, #rp do full[#full + 1] = rp[i] end
            return format("%s:%s:%s:%s::/64", full[1], full[2], full[3], full[4])
        end
        local parts = {}
        for h in clean:gmatch("[^:]+") do parts[#parts + 1] = h end
        if #parts == 8 then
            return format("%s:%s:%s:%s::/64", parts[1], parts[2], parts[3], parts[4])
        end
    end
    return nil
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
    local source = tostring(opts.source or "edge_honeypot"):gsub('[^%w%-%._:]', '')

    local body = format(
        '{"prefix":"%s","severity":"%s","ttl_seconds":%d,"source":"%s"}',
        prefix, severity, math.floor(ttl), source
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
    sock:settimeout(1500)
    local ok, err = sock:connect(req.host, req.port)
    if not ok then
        return false, err
    end
    local raw = format(
        "POST %s HTTP/1.1\r\nHost: %s:%d\r\nContent-Type: application/json\r\nX-WordYeah-Signature: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
        req.path, req.host, req.port, req.headers["X-WordYeah-Signature"], #req.body, req.body
    )
    local bytes, serr = sock:send(raw)
    if not bytes then
        sock:close()
        return false, serr
    end
    sock:receive("*l")
    sock:close()
    return true, nil
end

-- Handle a request to a robots.txt-disallowed invisible nofollow honeypot route.
-- Responds cleanly with HTTP 404/410 and asynchronously reports the subnet prefix.
function M.handle_trap(opts)
    opts = opts or {}
    local n = opts.ngx or _G.ngx
    local vars = (n and n.var) or {}
    local remote_addr = tostring(opts.remote_addr or vars.remote_addr or "")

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

    if not is_whitelisted and shield and shield.hmac_sha256_hex and opts.feedback_hmac_secret then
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
        feedback_sent = feedback_sent,
        feedback_request = req,
    }
end

return M
