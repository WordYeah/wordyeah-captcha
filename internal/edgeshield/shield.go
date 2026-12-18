package edgeshield

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
)

const (
	CookieName        = "wy_edge_clearance"
	DefaultThreshold  = 35
	DefaultDifficulty = 4
	DefaultCookieTTL  = 1800
	MaxCookieTTL      = 1800
	DefaultTokenTTL   = 120
)

var defaultAutomationMarkers = []string{
	"headlesschrome", "headless", "puppeteer", "playwright", "selenium",
	"phantomjs", "webdriver", "python-requests", "python-urllib", "aiohttp",
	"httpx", "scrapy", "curl/", "wget/", "go-http-client", "okhttp",
	"java/", "libwww-perl", "axios/", "node-fetch", "undici", "bytespider", "ccbot",
}

var defaultBypassExtensions = map[string]struct{}{
	".css": {}, ".js": {}, ".mjs": {}, ".map": {},
	".png": {}, ".jpg": {}, ".jpeg": {}, ".gif": {}, ".webp": {}, ".avif": {}, ".svg": {}, ".ico": {},
	".woff": {}, ".woff2": {}, ".ttf": {}, ".otf": {}, ".eot": {},
	".txt": {}, ".xml": {}, ".pdf": {}, ".mp4": {}, ".webm": {},
}

var defaultBypassPrefixes = []string{
	"/.well-known/",
	"/_challenge/",
	"/_wy_edge/",
	"/healthz",
	"/readyz",
	"/ping",
	"/robots.txt",
	"/favicon.ico",
	"/llms.txt",
	"/skill.md",
}

// EvalInput holds request metadata forwarded by Nginx auth_request / Caddy forward_auth.
type EvalInput struct {
	Host          string
	URI           string
	Method        string
	Protocol      string
	SSLProtocol   string
	JA4           string
	UserAgent     string
	SecChUA       string
	AcceptLang    string
	SecFetchMode  string
	ASNRisk       string
	ClientIP      netip.Addr
	CookieValue   string
	Threshold     int
	BaseDiff      int
	UnderAttack   bool
	AllowBots     bool
	ExtraBypasses []string
}

// RiskReport summarizes L1.5 edge scoring without storing visitor PII.
type RiskReport struct {
	Score   int
	Signals []string
	Bot     BotCheckResult
}

func hasDotSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." || seg == "." {
			return true
		}
	}
	return false
}

func hasPathTraversalOrUnsafeEncoding(rawPath string) bool {
	if rawPath == "" {
		return false
	}
	lowerRaw := strings.ToLower(rawPath)
	if strings.Contains(lowerRaw, "\\") ||
		strings.Contains(lowerRaw, "%5c") ||
		strings.Contains(lowerRaw, "%2e") ||
		strings.Contains(lowerRaw, "%00") ||
		strings.ContainsRune(rawPath, '\x00') {
		return true
	}
	if hasDotSegment(rawPath) {
		return true
	}
	unesc, err := url.PathUnescape(rawPath)
	if err != nil {
		return true
	}
	if strings.Contains(unesc, "\\") || strings.ContainsRune(unesc, '\x00') || hasDotSegment(unesc) {
		return true
	}
	// Guard against double-encoded traversal (e.g. %252e%252e).
	if strings.Contains(strings.ToLower(unesc), "%2e") || strings.Contains(strings.ToLower(unesc), "%5c") {
		return true
	}
	return false
}

func matchBypassPrefixStrict(cleanPath, prefix string) bool {
	p := strings.TrimSpace(prefix)
	if p == "" {
		return false
	}
	// Directory prefixes ending with "/" must match that exact directory prefix.
	if strings.HasSuffix(p, "/") {
		return strings.HasPrefix(cleanPath, p)
	}
	// Exact file-like routes (e.g. /llms.txt, /robots.txt, /favicon.ico, /skill.md)
	// must match exact path only (after query string stripping), never /llms.txt.bak or /llms.txt/x.
	lastSlash := strings.LastIndexByte(p, '/')
	lastSeg := p[lastSlash+1:]
	if strings.ContainsRune(lastSeg, '.') {
		return cleanPath == p
	}
	// Segment-bounded route prefixes (e.g. /healthz matches /healthz or /healthz/..., NOT /healthz-anything).
	return cleanPath == p || strings.HasPrefix(cleanPath, p+"/")
}

// IsStaticOrSystemBypass reports whether URI is a static asset or system route
// that must never be trapped behind an HTML PoW interstitial.
func IsStaticOrSystemBypass(rawURI string, extraPrefixes []string) (bool, string) {
	uri := rawURI
	if idx := strings.IndexAny(uri, "?#"); idx >= 0 {
		uri = uri[:idx]
	}
	if uri == "" {
		uri = "/"
	}
	// Never bypass any request attempting path traversal or encoded-dot tricks.
	if hasPathTraversalOrUnsafeEncoding(uri) {
		return false, ""
	}
	if !strings.HasPrefix(uri, "/") {
		uri = "/" + uri
	}
	hadTrailingSlash := len(uri) > 1 && strings.HasSuffix(uri, "/")
	cleaned := path.Clean(uri)
	if hadTrailingSlash && cleaned != "/" && !strings.HasSuffix(cleaned, "/") {
		cleaned += "/"
	}
	for _, p := range defaultBypassPrefixes {
		if matchBypassPrefixStrict(cleaned, p) {
			return true, "bypass_prefix"
		}
	}
	for _, p := range extraPrefixes {
		if matchBypassPrefixStrict(cleaned, p) {
			return true, "bypass_prefix"
		}
	}
	// Check static file extension strictly on the final path segment.
	lastSlash := strings.LastIndexByte(cleaned, '/')
	base := cleaned[lastSlash+1:]
	if dot := strings.LastIndexByte(base, '.'); dot >= 0 && dot < len(base)-1 {
		ext := strings.ToLower(base[dot:])
		if _, ok := defaultBypassExtensions[ext]; ok {
			return true, "bypass_static_asset"
		}
	}
	return false, ""
}

func hasAnyMarker(val string, markers []string) bool {
	lv := strings.ToLower(strings.TrimSpace(val))
	if lv == "" {
		return false
	}
	for _, m := range markers {
		if strings.Contains(lv, m) {
			return true
		}
	}
	return false
}

func isModernBrowserUA(ua string) bool {
	lv := strings.ToLower(strings.TrimSpace(ua))
	if lv == "" || hasAnyMarker(lv, defaultAutomationMarkers) {
		return false
	}
	return strings.Contains(lv, "chrome/") ||
		strings.Contains(lv, "crios/") ||
		strings.Contains(lv, "edg/") ||
		strings.Contains(lv, "firefox/") ||
		strings.Contains(lv, "fxios/") ||
		strings.Contains(lv, "safari/")
}

func isNonBrowserJA4(ja4 string) bool {
	lv := strings.ToLower(strings.TrimSpace(ja4))
	if lv == "" {
		return false
	}
	for _, p := range []string{"t12", "t11", "t10", "ts3", "d12", "q12"} {
		if strings.HasPrefix(lv, p) {
			return true
		}
	}
	if len(lv) < 10 {
		return true
	}
	ver := lv[1:3]
	sni := lv[3:4]
	ciphers, err1 := strconv.Atoi(lv[4:6])
	exts, err2 := strconv.Atoi(lv[6:8])
	alpn := lv[8:10]
	if err1 != nil || err2 != nil {
		return true
	}
	if ver != "13" || sni != "d" || alpn == "00" || ciphers < 8 || exts < 8 {
		return true
	}
	return false
}

// AssessRisk computes the 0..100 L1.5 edge risk score, combining protocol, header,
// verified search-bot spoofing, ASN, and live subnet feedback boost.
func AssessRisk(in EvalInput, subnetBoost int) RiskReport {
	score := 0
	var signals []string

	ua := strings.TrimSpace(in.UserAgent)
	botRes := VerifySearchBot(ua, in.ClientIP)
	hasAuto := hasAnyMarker(ua, defaultAutomationMarkers) || hasAnyMarker(in.SecChUA, defaultAutomationMarkers)
	modernBrowser := !botRes.IsBotUA && isModernBrowserUA(ua)

	if ua == "" {
		score += 25
		signals = append(signals, "missing_ua")
	} else if hasAuto {
		score += 40
		signals = append(signals, "automation_ua")
	} else if botRes.Spoofed {
		score += 50
		signals = append(signals, "spoofed_search_bot")
	}

	sp := strings.ToLower(strings.TrimSpace(in.SSLProtocol))
	isLegacyTLS := sp == "tlsv1.2" || sp == "tlsv1.1" || sp == "tlsv1" || sp == "sslv3"
	if in.JA4 != "" && (modernBrowser || hasAuto) && isNonBrowserJA4(in.JA4) {
		score += 40
		signals = append(signals, "ja4_ua_mismatch")
	} else if modernBrowser && isLegacyTLS {
		// Also enforce TLS protocol mismatch when JA4 is absent or contradicts a legacy TLS handshake.
		score += 40
		signals = append(signals, "tls_ua_mismatch")
	}

	if modernBrowser && (strings.TrimSpace(in.AcceptLang) == "" || strings.TrimSpace(in.SecFetchMode) == "") {
		score += 20
		signals = append(signals, "missing_browser_headers")
	}

	if strings.EqualFold(strings.TrimSpace(in.Protocol), "HTTP/1.0") {
		score += 20
		signals = append(signals, "http_1_0")
	}

	switch strings.ToLower(strings.TrimSpace(in.ASNRisk)) {
	case "high":
		score += 45
		signals = append(signals, "asn_high")
	case "datacenter":
		score += 35
		signals = append(signals, "asn_datacenter")
	case "medium":
		score += 20
		signals = append(signals, "asn_medium")
	}

	if subnetBoost > 0 {
		score += subnetBoost
		signals = append(signals, "subnet_feedback")
	}

	if score > 100 {
		score = 100
	}
	return RiskReport{Score: score, Signals: signals, Bot: botRes}
}

// ClampDifficulty bounds edge PoW difficulty to 1..6 leading hex zeros.
func ClampDifficulty(d int) int {
	if d < 1 {
		return 1
	}
	if d > 6 {
		return 6
	}
	return d
}

// DynamicDifficulty scales PoW difficulty from baseDiff based on risk score and attack mode.
func DynamicDifficulty(baseDiff, riskScore int, underAttack bool) int {
	base := ClampDifficulty(baseDiff)
	if riskScore >= 90 {
		return ClampDifficulty(base + 2)
	}
	if riskScore >= 70 || underAttack {
		return ClampDifficulty(base + 1)
	}
	return base
}

func hmacHex(secret []byte, payload string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

func RandomNonceHex(numBytes int) string {
	b := make([]byte, numBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func hostBinding(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return ""
	}
	if splitHost, _, err := net.SplitHostPort(h); err == nil {
		h = splitHost
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	return h
}

// SignChallengeToken mints an exp.nonce.diff.sig token bound to host and difficulty.
func SignChallengeToken(secret []byte, exp int64, nonce string, difficulty int, host string) string {
	diff := ClampDifficulty(difficulty)
	payload := "pow:" + strconv.FormatInt(exp, 10) + "." + nonce + "." + strconv.Itoa(diff) + "." + hostBinding(host)
	sig := hmacHex(secret, payload)
	return strconv.FormatInt(exp, 10) + "." + nonce + "." + strconv.Itoa(diff) + "." + sig
}

// VerifyChallengeToken validates token syntax, expiration, and HMAC signature across keyring secrets.
func VerifyChallengeToken(token string, secrets [][]byte, nowUnix int64, host string) (nonce string, difficulty int, reason string) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 4 {
		return "", 0, "malformed"
	}
	exp, err1 := strconv.ParseInt(parts[0], 10, 64)
	nonce = parts[1]
	diff, err2 := strconv.Atoi(parts[2])
	sig := strings.ToLower(parts[3])
	if err1 != nil || err2 != nil || len(nonce) < 16 || len(nonce) > 64 || len(sig) != 64 {
		return "", 0, "malformed"
	}
	if diff < 1 || diff > 6 {
		return "", 0, "malformed"
	}
	if exp <= nowUnix {
		return "", 0, "expired"
	}
	payload := "pow:" + parts[0] + "." + nonce + "." + parts[2] + "." + hostBinding(host)
	for _, sec := range secrets {
		if len(sec) == 0 {
			continue
		}
		expected := hmacHex(sec, payload)
		if subtle.ConstantTimeCompare([]byte(expected), []byte(sig)) == 1 {
			return nonce, diff, ""
		}
	}
	return "", 0, "bad_signature"
}

// VerifyPoW checks sha256(nonce + ":" + solution) has difficulty leading hex '0' chars.
func VerifyPoW(nonce, solution string, difficulty int) bool {
	if nonce == "" || solution == "" {
		return false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(solution), 10, 64)
	if err != nil || n < 0 {
		return false
	}
	diff := ClampDifficulty(difficulty)
	sum := sha256.Sum256([]byte(nonce + ":" + strconv.FormatInt(n, 10)))
	hexStr := hex.EncodeToString(sum[:])
	for i := 0; i < diff; i++ {
		if hexStr[i] != '0' {
			return false
		}
	}
	return true
}

// SignClearanceCookie mints exp.nonce.sig bound to lowercase host.
func SignClearanceCookie(secret []byte, exp int64, nonce, host string) string {
	payload := strconv.FormatInt(exp, 10) + "." + nonce + "." + hostBinding(host)
	sig := hmacHex(secret, payload)
	return strconv.FormatInt(exp, 10) + "." + nonce + "." + sig
}

// VerifyClearanceCookie validates wy_edge_clearance cookie value.
func VerifyClearanceCookie(cookieVal string, secrets [][]byte, nowUnix int64, host string, maxTTL int64) bool {
	parts := strings.Split(strings.TrimSpace(cookieVal), ".")
	if len(parts) != 3 {
		return false
	}
	exp, err := strconv.ParseInt(parts[0], 10, 64)
	nonce := parts[1]
	sig := strings.ToLower(parts[2])
	if err != nil || len(nonce) < 8 || len(nonce) > 64 || len(sig) != 64 {
		return false
	}
	if exp <= nowUnix {
		return false
	}
	if maxTTL > 0 && exp > nowUnix+maxTTL+60 {
		return false
	}
	payload := parts[0] + "." + nonce + "." + hostBinding(host)
	for _, sec := range secrets {
		if len(sec) == 0 {
			continue
		}
		expected := hmacHex(sec, payload)
		if subtle.ConstantTimeCompare([]byte(expected), []byte(sig)) == 1 {
			return true
		}
	}
	return false
}
