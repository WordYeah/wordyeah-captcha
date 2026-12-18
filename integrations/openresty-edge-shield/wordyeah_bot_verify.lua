-- WordYeah Edge Shield: Verified Search-Bot CIDR & rDNS Validator
-- Prevents trivial User-Agent spoofing ("User-Agent: Googlebot") from bypassing edge shields.
-- Zero external dependencies; compatible with OpenResty LuaJIT 2.1 and Lua 5.1 - 5.4.

local M = {
    _VERSION = "0.2.0",
}

local lower = string.lower
local find = string.find

-- Official public IPv4 ranges for major legitimate search crawlers.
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
        },
    },
    {
        name = "applebot",
        markers = { "applebot" },
        rdns_suffixes = { ".applebot.apple.com" },
        cidrs = {
            "17.0.0.0/8",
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
