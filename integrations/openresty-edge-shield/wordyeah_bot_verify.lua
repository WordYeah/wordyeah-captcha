-- WordYeah Edge Shield: Verified Search-Bot CIDR & rDNS Validator
-- Prevents trivial User-Agent spoofing ("User-Agent: Googlebot") from bypassing edge shields.
-- Zero external dependencies; compatible with OpenResty LuaJIT 2.1 and Lua 5.1 - 5.4.

local M = {
    _VERSION = "0.2.0",
}

local lower = string.lower
local find = string.find
local match = string.match
local floor = math.floor

local function parse_ipv4(ip)
    if type(ip) ~= "string" then return nil end
    local a, b, c, d = match(ip, "^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then return nil end
    a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
    if a > 255 or b > 255 or c > 255 or d > 255 then return nil end
    return a * 16777216 + b * 65536 + c * 256 + d
end

local function parse_ipv6_words(ip)
    if type(ip) ~= "string" then return nil end
    local s = lower((ip:gsub("^%s+", ""):gsub("%s+$", "")))
    s = s:gsub("^%[", ""):gsub("%]$", "")
    if s == "" or not find(s, ":", 1, true) then
        return nil
    end
    -- Reject triple colon or multiple "::"
    if find(s, ":::", 1, true) then
        return nil
    end
    local dcolon_s, dcolon_e = find(s, "::", 1, true)
    if dcolon_s and find(s, "::", dcolon_e + 1, true) then
        return nil
    end

    -- Handle embedded IPv4 tail (e.g. ::ffff:192.0.2.128 or 0:0:0:0:0:ffff:66.249.66.1)
    local v4_words = nil
    local last_colon = s:match("^.*():")
    if last_colon then
        local tail = s:sub(last_colon + 1)
        if find(tail, ".", 1, true) then
            local a, b, c, d = match(tail, "^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
            if not a then return nil end
            a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
            if a > 255 or b > 255 or c > 255 or d > 255 then return nil end
            v4_words = { a * 256 + b, c * 256 + d }
            if last_colon > 1 and s:sub(last_colon - 1, last_colon) == "::" then
                s = s:sub(1, last_colon)
            else
                s = s:sub(1, last_colon - 1)
            end
        end
    end

    local function parse_side(part)
        local out = {}
        if part == "" then return out end
        if part:sub(1, 1) == ":" or part:sub(-1) == ":" then
            return nil
        end
        for grp in part:gmatch("[^:]+") do
            if #grp < 1 or #grp > 4 or not match(grp, "^[0-9a-f]+$") then
                return nil
            end
            out[#out + 1] = tonumber(grp, 16)
        end
        return out
    end

    local target_groups = v4_words and 6 or 8
    local words = {}
    if dcolon_s then
        local left_str = s:sub(1, dcolon_s - 1)
        local right_str = s:sub(dcolon_e + 1)
        local lp = parse_side(left_str)
        local rp = parse_side(right_str)
        if not lp or not rp then return nil end
        local fill = target_groups - #lp - #rp
        if fill < 1 then return nil end
        for i = 1, #lp do words[#words + 1] = lp[i] end
        for _ = 1, fill do words[#words + 1] = 0 end
        for i = 1, #rp do words[#words + 1] = rp[i] end
    else
        local all = parse_side(s)
        if not all or #all ~= target_groups then return nil end
        words = all
    end

    if v4_words then
        words[#words + 1] = v4_words[1]
        words[#words + 1] = v4_words[2]
    end
    if #words ~= 8 then return nil end
    return words
end

local function unmap_ipv4_from_v6(words)
    if words[1] == 0 and words[2] == 0 and words[3] == 0
        and words[4] == 0 and words[5] == 0 and words[6] == 0xffff then
        return words[7] * 65536 + words[8]
    end
    return nil
end

-- Matches an IPv4 or IPv6 address (including compressed :: and IPv4-mapped ::ffff:a.b.c.d)
-- against an IPv4 or IPv6 CIDR or bare IP literal.
function M.ip_matches_cidr(ip, cidr)
    if type(ip) ~= "string" or type(cidr) ~= "string" then
        return false
    end
    local clean_ip = (ip:gsub("^%s+", ""):gsub("%s+$", ""))
    local clean_cidr = (cidr:gsub("^%s+", ""):gsub("%s+$", ""))
    if clean_ip == "" or clean_cidr == "" then
        return false
    end
    if clean_ip == clean_cidr then
        return true
    end

    local net_str, prefix_str = match(clean_cidr, "^([^/]+)/(%d+)$")
    local has_prefix = (net_str ~= nil)
    if not has_prefix then
        net_str = clean_cidr
    end

    -- Try IPv4 CIDR/IP matching first (unmapping ::ffff:a.b.c.d automatically).
    local net_v4 = parse_ipv4(net_str)
    if net_v4 then
        local prefix = has_prefix and tonumber(prefix_str) or 32
        if not prefix or prefix < 0 or prefix > 32 then
            return false
        end
        local ip_v4 = parse_ipv4(clean_ip)
        if not ip_v4 then
            local ip_v6 = parse_ipv6_words(clean_ip)
            if ip_v6 then
                ip_v4 = unmap_ipv4_from_v6(ip_v6)
            end
        end
        if not ip_v4 then
            return false
        end
        if prefix == 0 then
            return true
        end
        local shift = 32 - prefix
        return floor(ip_v4 / (2 ^ shift)) == floor(net_v4 / (2 ^ shift))
    end

    -- IPv6 CIDR/IP matching.
    local net_v6 = parse_ipv6_words(net_str)
    if not net_v6 then
        return false
    end
    local prefix = has_prefix and tonumber(prefix_str) or 128
    if not prefix or prefix < 0 or prefix > 128 then
        return false
    end
    local ip_v6 = parse_ipv6_words(clean_ip)
    if not ip_v6 then
        return false
    end
    local full_words = floor(prefix / 16)
    for i = 1, full_words do
        if ip_v6[i] ~= net_v6[i] then
            return false
        end
    end
    local rem = prefix % 16
    if rem > 0 then
        local shift = 16 - rem
        local div = 2 ^ shift
        if floor(ip_v6[full_words + 1] / div) ~= floor(net_v6[full_words + 1] / div) then
            return false
        end
    end
    return true
end

-- Official public IPv4 & IPv6 ranges for major legitimate search crawlers.
-- Operators can extend or override via opts.bot_cidrs or opts.verify_rdns.
M.OFFICIAL_BOT_PROFILES = {
    {
        name = "googlebot",
        markers = { "googlebot", "adsbot-google", "google-inspectiontool", "apis-google" },
        rdns_suffixes = { ".googlebot.com", ".google.com" },
        cidrs = {
            "66.249.64.0/19",
            "64.233.160.0/19",
            "72.14.192.0/18",
            "209.85.128.0/17",
            "192.178.4.0/22",
            "34.100.182.96/28",
            "34.101.50.144/28",
            "2001:4860:4801::/48",
        },
    },
    {
        name = "bingbot",
        markers = { "bingbot", "adidxbot", "bingpreview" },
        rdns_suffixes = { ".search.msn.com" },
        cidrs = {
            "40.77.167.0/24",
            "40.77.188.0/22",
            "40.77.202.0/24",
            "157.55.39.0/24",
            "207.46.13.0/24",
            "52.167.144.0/24",
            "13.66.139.0/24",
            "2620:1ec:c11::/48",
            "2a01:111:f403::/48",
        },
    },
    {
        name = "applebot",
        markers = { "applebot" },
        rdns_suffixes = { ".applebot.apple.com" },
        cidrs = {
            "17.0.0.0/8",
            "2620:149:a44::/48",
        },
    },
    {
        name = "baiduspider",
        markers = { "baiduspider" },
        rdns_suffixes = { ".baidu.com", ".baidu.jp" },
        cidrs = {
            "180.76.15.0/24",
            "180.76.5.0/24",
            "180.76.6.0/24",
            "220.181.108.0/24",
            "220.181.51.0/24",
            "116.179.32.0/21",
            "123.125.71.0/24",
            "2400:da00::/32",
        },
    },
    {
        name = "duckduckbot",
        markers = { "duckduckbot" },
        rdns_suffixes = { ".duckduckgo.com" },
        cidrs = {
            "20.191.45.212/32",
            "40.88.21.235/32",
            "40.76.173.151/32",
            "40.76.163.7/32",
            "20.185.79.47/32",
            "52.142.26.175/32",
            "20.185.79.15/32",
            "52.142.24.149/32",
            "40.76.162.208/32",
            "40.76.163.23/32",
            "40.76.162.191/32",
            "40.76.162.247/32",
        },
    },
    {
        name = "yandexbot",
        markers = { "yandexbot", "yandeximages", "yandexmobilebot" },
        rdns_suffixes = { ".yandex.ru", ".yandex.net", ".yandex.com" },
        cidrs = {
            "5.255.253.0/24",
            "77.88.5.0/24",
            "87.250.224.0/24",
            "95.108.213.0/24",
            "141.8.142.0/24",
            "213.180.203.0/24",
            "2a02:6b8::/32",
        },
    },
    {
        name = "sogou",
        markers = { "sogou web spider", "sogou inst spider" },
        rdns_suffixes = { ".sogou.com" },
        cidrs = {
            "106.38.241.0/24",
            "123.126.113.0/24",
            "49.7.20.0/22",
        },
    },
}

local function match_profile(ua, profiles)
    if type(ua) ~= "string" or ua == "" then
        return nil
    end
    local lv = lower(ua)
    for i = 1, #profiles do
        local p = profiles[i]
        for j = 1, #p.markers do
            if find(lv, p.markers[j], 1, true) then
                return p
            end
        end
    end
    return nil
end

local function suffix_matches(host, suffixes)
    if type(host) ~= "string" or host == "" or type(suffixes) ~= "table" then
        return false
    end
    local lh = lower(host)
    if lh:sub(-1) == "." then
        lh = lh:sub(1, -2)
    end
    for i = 1, #suffixes do
        local suf = lower(suffixes[i])
        if #lh >= #suf and lh:sub(-#suf) == suf then
            return true
        end
    end
    return false
end

-- Verify whether a request claiming a search-bot UA genuinely originates from that bot.
-- ip_matches_cidr_fn(ip, cidr) must be supplied (provided by wordyeah_edge_shield.ip_matches_cidr).
-- Returns: { is_bot_ua = bool, verified = bool, spoofed = bool, bot_name = string|nil, method = string|nil }
function M.verify_search_bot(ua, remote_addr, ip_matches_cidr_fn, opts)
    opts = opts or {}
    ip_matches_cidr_fn = ip_matches_cidr_fn or M.ip_matches_cidr
    local profiles = opts.bot_profiles or M.OFFICIAL_BOT_PROFILES
    local profile = match_profile(ua, profiles)
    if not profile then
        return { is_bot_ua = false, verified = false, spoofed = false, bot_name = nil, method = nil }
    end

    local ip = tostring(remote_addr or "")
    if ip == "" then
        return { is_bot_ua = true, verified = false, spoofed = true, bot_name = profile.name, method = "empty_ip" }
    end

    -- 1. Check custom per-bot CIDR overrides first, then built-in official CIDRs.
    local extra_cidrs = opts.bot_cidrs and opts.bot_cidrs[profile.name]
    if type(extra_cidrs) == "table" and type(ip_matches_cidr_fn) == "function" then
        for i = 1, #extra_cidrs do
            if ip_matches_cidr_fn(ip, extra_cidrs[i]) then
                return { is_bot_ua = true, verified = true, spoofed = false, bot_name = profile.name, method = "custom_cidr" }
            end
        end
    end

    if type(ip_matches_cidr_fn) == "function" then
        for i = 1, #profile.cidrs do
            if ip_matches_cidr_fn(ip, profile.cidrs[i]) then
                return { is_bot_ua = true, verified = true, spoofed = false, bot_name = profile.name, method = "official_cidr" }
            end
        end
    end

    -- 2. Optional cached rDNS callback: verify_rdns(ip, profile.rdns_suffixes) -> host_string or bool.
    if type(opts.verify_rdns) == "function" then
        local n = opts.ngx or _G.ngx
        local dict_name = opts.shared_dict or "wordyeah_edge"
        local dict = n and n.shared and n.shared[dict_name]
        local cache_key = "botv:" .. profile.name .. ":" .. ip

        if dict and dict.get then
            local ok_g, cached = pcall(dict.get, dict, cache_key)
            if ok_g and (cached == "ok" or cached == "fail") then
                local v = (cached == "ok")
                return { is_bot_ua = true, verified = v, spoofed = not v, bot_name = profile.name, method = "rdns_cache" }
            end
        end

        local ok_fn, res = pcall(opts.verify_rdns, ip, profile.rdns_suffixes, profile.name)
        local verified = false
        if ok_fn then
            if res == true then
                verified = true
            elseif type(res) == "string" and suffix_matches(res, profile.rdns_suffixes) then
                verified = true
            end
        end
        if dict and dict.set then
            pcall(dict.set, dict, cache_key, verified and "ok" or "fail", tonumber(opts.bot_cache_ttl) or 3600)
        end
        return { is_bot_ua = true, verified = verified, spoofed = not verified, bot_name = profile.name, method = "rdns" }
    end

    return { is_bot_ua = true, verified = false, spoofed = true, bot_name = profile.name, method = "cidr_mismatch" }
end

return M
