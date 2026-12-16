package agentpass

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// PassportPrefix is the canonical wire prefix for signed WordYeah Agent Passports.
	PassportPrefix = "wy_ap_v1."
	// HeaderAgentPass is the HTTP request header carrying a signed Agent Passport.
	HeaderAgentPass = "X-WordYeah-Agent-Pass"

	PrincipalVerifiedAgent = "verified_agent"
	AuthMethodPassportV1   = "agent_passport_v1"
	AuthMethodRFC9421      = "rfc9421_ed25519"

	maxClockSkewSeconds     int64 = 30
	defaultRFC9421WindowSec int64 = 300
	maxQPSBuckets                 = 8192
)

// PassportClaims is the JSON payload embedded inside a wy_ap_v1 Agent Passport.
type PassportClaims struct {
	Version         int      `json:"v"`
	KeyID           string   `json:"kid"`
	JTI             string   `json:"jti"`
	AgentID         string   `json:"agent_id"`
	OwnerID         string   `json:"owner_id"`
	AllowedSitekeys []string `json:"allowed_sitekeys"`
	AllowedActions  []string `json:"allowed_actions,omitempty"`
	QPSLimit        int      `json:"qps_limit"`
	IssuedAt        int64    `json:"iat"`
	ExpiresAt       int64    `json:"exp"`
}

// PublicKeyEntry represents a trusted Ed25519 public key in the verifier key ring.
type PublicKeyEntry struct {
	KeyID           string   `json:"kid"`
	PublicKey       string   `json:"public_key"` // base64url (no padding) raw 32-byte Ed25519 public key
	AgentID         string   `json:"agent_id,omitempty"`
	AllowedSitekeys []string `json:"allowed_sitekeys,omitempty"`
	QPSLimit        int      `json:"qps_limit,omitempty"`
}

// VerifyResult captures the outcome of Agent Passport or RFC 9421 verification.
type VerifyResult struct {
	Valid         bool
	PrincipalType string // "verified_agent" on success
	AgentID       string
	KeyID         string
	JTI           string
	AuthMethod    string // "agent_passport_v1" or "rfc9421_ed25519"
	Reason        string // "verified", "invalid_format", "unknown_key", "invalid_signature", "expired", "revoked", "sitekey_not_allowed", "agent_rate_limited"
	Action        string // Non-empty only when the token explicitly bound and verified this action
	ReplayKey     string // Non-empty for RFC 9421 requests so replay stores can consume single-use signatures
	ExpiresAt     int64  // Unix seconds expiration for replay store TTL calculation
}

type trustedKey struct {
	entry PublicKeyEntry
	pub   ed25519.PublicKey
}

type qpsBucket struct {
	tokens     float64
	lastRefill time.Time
}

// Verifier validates Ed25519 Agent Passports and RFC 9421 HTTP Message Signatures
// against a trusted key ring, revocation list, and bounded per-agent QPS limiter.
type Verifier struct {
	keys    map[string]trustedKey
	revoked map[string]struct{}

	mu      sync.Mutex
	buckets map[string]*qpsBucket
}

// NewVerifier constructs a thread-safe Verifier from trusted public keys and revoked JTIs.
func NewVerifier(keys []PublicKeyEntry, revokedJTIs []string) *Verifier {
	keyMap := make(map[string]trustedKey, len(keys))
	for _, k := range keys {
		kid := strings.TrimSpace(k.KeyID)
		if kid == "" {
			continue
		}
		pub, err := decodeEd25519PublicKey(k.PublicKey)
		if err != nil {
			continue
		}
		cp := k
		cp.KeyID = kid
		cp.PublicKey = base64.RawURLEncoding.EncodeToString(pub)
		if len(k.AllowedSitekeys) > 0 {
			cp.AllowedSitekeys = append([]string(nil), k.AllowedSitekeys...)
		}
		keyMap[kid] = trustedKey{entry: cp, pub: pub}
	}

	revMap := make(map[string]struct{}, len(revokedJTIs))
	for _, jti := range revokedJTIs {
		if jti = strings.TrimSpace(jti); jti != "" {
			revMap[jti] = struct{}{}
		}
	}

	return &Verifier{
		keys:    keyMap,
		revoked: revMap,
		buckets: make(map[string]*qpsBucket),
	}
}

// IsPassportToken reports whether raw carries the wy_ap_v1 Agent Passport prefix.
func IsPassportToken(raw string) bool {
	return strings.HasPrefix(strings.TrimSpace(raw), PassportPrefix)
}

// SignPassport serializes claims and signs []byte("wy_ap_v1." + payloadB64) with priv.
func SignPassport(priv ed25519.PrivateKey, claims PassportClaims) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("invalid ed25519 private key length")
	}
	if claims.Version == 0 {
		claims.Version = 1
	}
	if claims.Version != 1 {
		return "", fmt.Errorf("unsupported passport version %d", claims.Version)
	}
	if strings.TrimSpace(claims.KeyID) == "" || strings.TrimSpace(claims.JTI) == "" || strings.TrimSpace(claims.AgentID) == "" {
		return "", errors.New("kid, jti, and agent_id are required")
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal passport claims: %w", err)
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := PassportPrefix + payloadB64
	sig := ed25519.Sign(priv, []byte(signingInput))
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)
	return signingInput + "." + sigB64, nil
}

// VerifyPassport verifies a wy_ap_v1 signed Agent Passport token for sitekey at now.
func (v *Verifier) VerifyPassport(token string, sitekey string, now time.Time) VerifyResult {
	return v.VerifyPassportWithAction(token, sitekey, "", now)
}

// VerifyPassportWithAction verifies a wy_ap_v1 signed Agent Passport token for sitekey
// and enforces least-privilege allowed_actions isolation when expectedAction is non-empty.
func (v *Verifier) VerifyPassportWithAction(token, sitekey, expectedAction string, now time.Time) VerifyResult {
	res := VerifyResult{AuthMethod: AuthMethodPassportV1}
	if v == nil {
		res.Reason = "unknown_key"
		return res
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	tok := strings.TrimSpace(token)
	if !strings.HasPrefix(tok, PassportPrefix) {
		res.Reason = "invalid_format"
		return res
	}
	rest := tok[len(PassportPrefix):]
	dot := strings.IndexByte(rest, '.')
	if dot <= 0 || dot == len(rest)-1 || strings.IndexByte(rest[dot+1:], '.') >= 0 {
		res.Reason = "invalid_format"
		return res
	}
	payloadB64 := rest[:dot]
	sigB64 := rest[dot+1:]

	sigBytes, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		res.Reason = "invalid_format"
		return res
	}

	payloadJSON, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil || len(payloadJSON) == 0 {
		res.Reason = "invalid_format"
		return res
	}

	var claims PassportClaims
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		res.Reason = "invalid_format"
		return res
	}
	claims.KeyID = strings.TrimSpace(claims.KeyID)
	claims.JTI = strings.TrimSpace(claims.JTI)
	claims.AgentID = strings.TrimSpace(claims.AgentID)
	if claims.Version != 1 || claims.KeyID == "" || claims.JTI == "" || claims.AgentID == "" {
		res.Reason = "invalid_format"
		return res
	}

	res.KeyID = claims.KeyID
	res.JTI = claims.JTI
	res.AgentID = claims.AgentID

	tk, ok := v.keys[claims.KeyID]
	if !ok {
		res.Reason = "unknown_key"
		return res
	}

	// Exact bytes signed by Ed25519 private key: []byte("wy_ap_v1." + payloadB64)
	signingInput := tok[:len(PassportPrefix)+len(payloadB64)]
	if !ed25519.Verify(tk.pub, []byte(signingInput), sigBytes) {
		res.Reason = "invalid_signature"
		return res
	}

	if _, isRevoked := v.revoked[claims.JTI]; isRevoked {
		res.Reason = "revoked"
		return res
	}

	nowUnix := now.Unix()
	if claims.IssuedAt > nowUnix+maxClockSkewSeconds || claims.ExpiresAt <= nowUnix {
		res.Reason = "expired"
		return res
	}

	if !sitekeyAllowed(claims.AllowedSitekeys, sitekey) {
		res.Reason = "sitekey_not_allowed"
		return res
	}
	if claimsUsesWildcardOnly(claims.AllowedSitekeys, sitekey) && !sitekeyExplicitlyAllowsWildcard(tk.entry.AllowedSitekeys) {
		res.Reason = "sitekey_not_allowed"
		return res
	}
	if len(tk.entry.AllowedSitekeys) > 0 && !sitekeyAllowed(tk.entry.AllowedSitekeys, sitekey) {
		res.Reason = "sitekey_not_allowed"
		return res
	}

	actionOK, boundAction := matchAllowedAction(claims.AllowedActions, expectedAction)
	if !actionOK {
		res.Reason = "agent_action_not_allowed"
		return res
	}

	qpsLimit := claims.QPSLimit
	if qpsLimit <= 0 {
		qpsLimit = tk.entry.QPSLimit
	}
	if qpsLimit > 0 && !v.allowQPS(claims.AgentID+"\x00"+claims.JTI, qpsLimit, now) {
		res.Reason = "agent_rate_limited"
		return res
	}

	res.Valid = true
	res.PrincipalType = PrincipalVerifiedAgent
	res.Reason = "verified"
	res.Action = boundAction
	res.ExpiresAt = claims.ExpiresAt
	return res
}

type parsedSigInput struct {
	label      string
	sigParams  string
	components []string
	created    int64
	hasCreated bool
	expires    int64
	hasExpires bool
	keyID      string
	alg        string
	nonce      string
}

// SignRFC9421Request signs an HTTP request with Ed25519 using IETF RFC 9421 headers
// covering ("@authority" "@method" "@path") plus "signature-agent" when present,
// along with a per-request random nonce for replay protection.
func SignRFC9421Request(r *http.Request, keyID string, priv ed25519.PrivateKey, created, expires time.Time) error {
	if r == nil {
		return errors.New("request is required")
	}
	keyID = strings.TrimSpace(keyID)
	if keyID == "" {
		return errors.New("keyID is required")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("invalid ed25519 private key length")
	}
	if created.IsZero() {
		created = time.Now().UTC()
	}

	components := []string{"@authority", "@method", "@path"}
	hasSigAgent := strings.TrimSpace(r.Header.Get(HeaderSignatureAgent)) != ""
	if hasSigAgent {
		components = append(components, "signature-agent")
	}
	var nonceBuf [8]byte
	_, _ = rand.Read(nonceBuf[:])
	nonceHex := hex.EncodeToString(nonceBuf[:])

	var sb strings.Builder
	if hasSigAgent {
		sb.WriteString(`("@authority" "@method" "@path" "signature-agent")`)
	} else {
		sb.WriteString(`("@authority" "@method" "@path")`)
	}
	sb.WriteString(";created=")
	sb.WriteString(strconv.FormatInt(created.Unix(), 10))
	if !expires.IsZero() {
		sb.WriteString(";expires=")
		sb.WriteString(strconv.FormatInt(expires.Unix(), 10))
	}
	sb.WriteString(`;keyid="`)
	sb.WriteString(escapeQuotedString(keyID))
	sb.WriteString(`";alg="ed25519";nonce="`)
	sb.WriteString(nonceHex)
	sb.WriteByte('"')
	sigParams := sb.String()

	base, err := buildRFC9421SignatureBase(r, components, sigParams)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(priv, base)
	r.Header.Set("Signature-Input", "sig1="+sigParams)
	r.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(sig)+":")
	return nil
}

// VerifyRFC9421Request verifies an IETF RFC 9421 Ed25519 HTTP Message Signature
// carried in Signature-Input and Signature headers.
func (v *Verifier) VerifyRFC9421Request(r *http.Request, sitekey string, now time.Time) VerifyResult {
	res := VerifyResult{AuthMethod: AuthMethodRFC9421}
	if v == nil {
		res.Reason = "unknown_key"
		return res
	}
	if r == nil {
		res.Reason = "invalid_format"
		return res
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	sigInputHeader := strings.TrimSpace(r.Header.Get("Signature-Input"))
	sigHeader := strings.TrimSpace(r.Header.Get("Signature"))
	if sigInputHeader == "" || sigHeader == "" {
		res.Reason = "invalid_format"
		return res
	}

	inputs, err := parseSignatureInputHeader(sigInputHeader)
	if err != nil || len(inputs) == 0 {
		res.Reason = "invalid_format"
		return res
	}
	sigs, err := parseSignatureHeader(sigHeader)
	if err != nil || len(sigs) == 0 {
		res.Reason = "invalid_format"
		return res
	}

	var matched *parsedSigInput
	var sigBytes []byte
	for i := range inputs {
		if sb, ok := sigs[inputs[i].label]; ok {
			matched = &inputs[i]
			sigBytes = sb
			break
		}
	}
	if matched == nil || len(sigBytes) != ed25519.SignatureSize {
		res.Reason = "invalid_format"
		return res
	}
	if len(matched.components) == 0 || !matched.hasCreated || matched.keyID == "" {
		res.Reason = "invalid_format"
		return res
	}
	if matched.alg != "" && !strings.EqualFold(matched.alg, "ed25519") {
		res.Reason = "invalid_format"
		return res
	}
	requireSigAgent := strings.TrimSpace(r.Header.Get(HeaderSignatureAgent)) != ""
	if !hasMandatoryRFC9421Components(matched.components, requireSigAgent) {
		res.Reason = "invalid_format"
		return res
	}

	res.KeyID = matched.keyID
	tk, ok := v.keys[matched.keyID]
	if !ok {
		res.Reason = "unknown_key"
		return res
	}
	agentID := strings.TrimSpace(tk.entry.AgentID)
	if agentID == "" {
		agentID = matched.keyID
	}
	res.AgentID = agentID

	base, err := buildRFC9421SignatureBase(r, matched.components, matched.sigParams)
	if err != nil {
		res.Reason = "invalid_format"
		return res
	}
	if !ed25519.Verify(tk.pub, base, sigBytes) {
		res.Reason = "invalid_signature"
		return res
	}

	nowUnix := now.Unix()
	if matched.created > nowUnix+maxClockSkewSeconds || nowUnix-matched.created > defaultRFC9421WindowSec {
		res.Reason = "expired"
		return res
	}
	effectiveExpires := matched.created + defaultRFC9421WindowSec
	if matched.hasExpires {
		if matched.expires <= nowUnix ||
			matched.expires <= matched.created ||
			matched.expires-matched.created > defaultRFC9421WindowSec ||
			matched.expires > nowUnix+defaultRFC9421WindowSec {
			res.Reason = "expired"
			return res
		}
		effectiveExpires = matched.expires
	}

	if !sitekeyAllowed(tk.entry.AllowedSitekeys, sitekey) {
		res.Reason = "sitekey_not_allowed"
		return res
	}

	if tk.entry.QPSLimit > 0 && !v.allowQPS(agentID+"\x00rfc9421:"+matched.keyID, tk.entry.QPSLimit, now) {
		res.Reason = "agent_rate_limited"
		return res
	}

	res.Valid = true
	res.PrincipalType = PrincipalVerifiedAgent
	res.Reason = "verified"
	res.ExpiresAt = effectiveExpires
	if matched.nonce != "" {
		res.ReplayKey = "rfc9421:" + matched.keyID + ":" + matched.nonce
	} else {
		sigSum := sha256.Sum256(sigBytes)
		res.ReplayKey = "rfc9421:" + matched.keyID + ":" + hex.EncodeToString(sigSum[:])
	}
	return res
}

type wellKnownEndpoints struct {
	Issue              string `json:"issue"`
	SiteVerify         string `json:"siteverify"`
	Widget             string `json:"widget"`
	SignatureDirectory string `json:"signature_directory"`
}

type wellKnownHeaders struct {
	AgentPassport string   `json:"agent_passport"`
	RFC9421       []string `json:"rfc9421"`
	PrivacyPass   string   `json:"privacy_pass"`
	TraceContext  string   `json:"trace_context"`
}

type wellKnownComputeToAccess struct {
	Enabled             bool   `json:"enabled"`
	RecommendedProtocol string `json:"recommended_protocol"`
	Instructions        string `json:"instructions"`
}

type wellKnownJWK struct {
	KeyID string `json:"kid"`
	Kty   string `json:"kty"`
	Crv   string `json:"crv"`
	X     string `json:"x"`
}

type wellKnownAgentDoc struct {
	SchemaVersion   string                   `json:"schema_version"`
	Service         string                   `json:"service"`
	Standards       []string                 `json:"standards"`
	AuthMethods     []string                 `json:"auth_methods"`
	PoWProtocols    []string                 `json:"pow_protocols"`
	Endpoints       wellKnownEndpoints       `json:"endpoints"`
	Headers         wellKnownHeaders         `json:"headers"`
	ComputeToAccess wellKnownComputeToAccess `json:"compute_to_access"`
	PublicKeys      []wellKnownJWK           `json:"public_keys"`
}

// BuildWellKnownAgentDoc builds the JSON body for GET /.well-known/wordyeah-agent.json.
// Only validated raw 32-byte Ed25519 public keys are emitted in JWKS OKP format.
func BuildWellKnownAgentDoc(publicBaseURL string, keys []PublicKeyEntry) []byte {
	base := strings.TrimRight(strings.TrimSpace(publicBaseURL), "/")
	pubKeys := make([]wellKnownJWK, 0, len(keys))
	seen := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		kid := strings.TrimSpace(k.KeyID)
		if kid == "" {
			continue
		}
		if _, dup := seen[kid]; dup {
			continue
		}
		pub, err := decodeEd25519PublicKey(k.PublicKey)
		if err != nil {
			continue
		}
		seen[kid] = struct{}{}
		pubKeys = append(pubKeys, wellKnownJWK{
			KeyID: kid,
			Kty:   "OKP",
			Crv:   "Ed25519",
			X:     base64.RawURLEncoding.EncodeToString(pub),
		})
	}

	doc := wellKnownAgentDoc{
		SchemaVersion: "1.0",
		Service:       "wordyeah-captcha",
		Standards:     []string{"RFC-9421", "RFC-9457", "RFC-9576", "RFC-9578", "W3C-Trace-Context", "WCAG-2.2-AA"},
		AuthMethods:   []string{"wordyeah-agent-passport-v1", "rfc9421-ed25519", "rfc9421-federated-directory", "ietf-privacy-pass-v1"},
		PoWProtocols:  []string{"wordyeah-pow-v2", "altcha-sha256-v1", "cap-sha256-v1"},
		Endpoints: wellKnownEndpoints{
			Issue:              base + "/v1/public/challenge/issue",
			SiteVerify:         base + "/v1/siteverify",
			Widget:             base + "/v1/public/widget.js",
			SignatureDirectory: base + WellKnownSignaturesDirectoryPath,
		},
		Headers: wellKnownHeaders{
			AgentPassport: HeaderAgentPass,
			RFC9421:       []string{"Signature-Input", "Signature", HeaderSignatureAgent},
			PrivacyPass:   "Authorization: PrivateToken",
			TraceContext:  "traceparent",
		},
		ComputeToAccess: wellKnownComputeToAccess{
			Enabled:             true,
			RecommendedProtocol: "wordyeah-pow-v2",
			Instructions:        "Unauthenticated agents may request a wordyeah-pow-v2 challenge from endpoints.issue, solve all K SHA-256 sub-puzzles (SHA256(salt:i:solution)), and submit the base64 JSON proof to endpoints.siteverify.",
		},
		PublicKeys: pubKeys,
	}
	b, _ := json.Marshal(doc)
	return b
}

type signatureDirectoryJWK struct {
	Kty   string `json:"kty"`
	Crv   string `json:"crv"`
	KeyID string `json:"kid"`
	X     string `json:"x"`
	Use   string `json:"use"`
	Alg   string `json:"alg"`
}

type signatureDirectoryDoc struct {
	Keys []signatureDirectoryJWK `json:"keys"`
}

// BuildSignatureDirectoryDoc builds the IETF RFC 9421 / Web Bot Auth HTTP Message
// Signatures Directory JWKS JSON body for GET /.well-known/http-message-signatures-directory.
// Only validated raw 32-byte Ed25519 public keys are emitted; private keys are never included.
func BuildSignatureDirectoryDoc(keys []PublicKeyEntry) []byte {
	pubKeys := make([]signatureDirectoryJWK, 0, len(keys))
	seen := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		kid := strings.TrimSpace(k.KeyID)
		if kid == "" {
			continue
		}
		if _, dup := seen[kid]; dup {
			continue
		}
		pub, err := decodeEd25519PublicKey(k.PublicKey)
		if err != nil {
			continue
		}
		seen[kid] = struct{}{}
		pubKeys = append(pubKeys, signatureDirectoryJWK{
			Kty:   "OKP",
			Crv:   "Ed25519",
			KeyID: kid,
			X:     base64.RawURLEncoding.EncodeToString(pub),
			Use:   "sig",
			Alg:   "EdDSA",
		})
	}
	b, _ := json.Marshal(signatureDirectoryDoc{Keys: pubKeys})
	return b
}

func (v *Verifier) allowQPS(bucketKey string, qps int, now time.Time) bool {
	if qps <= 0 {
		return true
	}
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.buckets == nil {
		v.buckets = make(map[string]*qpsBucket)
	}
	b, ok := v.buckets[bucketKey]
	if !ok {
		if len(v.buckets) >= maxQPSBuckets {
			removed := 0
			for k, existing := range v.buckets {
				if now.Sub(existing.lastRefill) > time.Minute || removed < 64 {
					delete(v.buckets, k)
					removed++
					if removed >= 128 {
						break
					}
				}
			}
		}
		b = &qpsBucket{
			tokens:     float64(qps),
			lastRefill: now,
		}
		v.buckets[bucketKey] = b
	} else {
		elapsed := now.Sub(b.lastRefill).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * float64(qps)
			if b.tokens > float64(qps) {
				b.tokens = float64(qps)
			}
			b.lastRefill = now
		}
	}

	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func sitekeyAllowed(allowed []string, sitekey string) bool {
	if len(allowed) == 0 {
		return false
	}
	target := []byte(strings.TrimSpace(sitekey))
	for _, entry := range allowed {
		cand := strings.TrimSpace(entry)
		if cand == "*" {
			return true
		}
		if len(target) > 0 && subtle.ConstantTimeCompare([]byte(cand), target) == 1 {
			return true
		}
	}
	return false
}

func sitekeyExplicitlyAllowsWildcard(allowed []string) bool {
	for _, entry := range allowed {
		if strings.TrimSpace(entry) == "*" {
			return true
		}
	}
	return false
}

func claimsUsesWildcardOnly(allowed []string, sitekey string) bool {
	target := []byte(strings.TrimSpace(sitekey))
	hasWildcard := false
	for _, entry := range allowed {
		cand := strings.TrimSpace(entry)
		if cand == "*" {
			hasWildcard = true
			continue
		}
		if len(target) > 0 && subtle.ConstantTimeCompare([]byte(cand), target) == 1 {
			return false
		}
	}
	return hasWildcard
}

func hasMandatoryRFC9421Components(components []string, requireSigAgent bool) bool {
	var hasAuth, hasMethod, hasPath, hasSigAgent bool
	seen := make(map[string]struct{}, len(components))
	for _, raw := range components {
		c := strings.ToLower(strings.TrimSpace(raw))
		if c == "" {
			return false
		}
		if _, dup := seen[c]; dup {
			return false
		}
		seen[c] = struct{}{}
		switch c {
		case "@authority":
			hasAuth = true
		case "@method":
			hasMethod = true
		case "@path":
			hasPath = true
		case "signature-agent":
			hasSigAgent = true
		}
	}
	if !hasAuth || !hasMethod || !hasPath {
		return false
	}
	if requireSigAgent && !hasSigAgent {
		return false
	}
	return true
}

func matchAllowedAction(allowed []string, expectedAction string) (bool, string) {
	expected := strings.TrimSpace(expectedAction)
	if expected == "" || len(allowed) == 0 {
		return true, ""
	}
	target := []byte(expected)
	exactMatched := false
	wildcardMatched := false
	for _, entry := range allowed {
		cand := strings.TrimSpace(entry)
		if cand == "*" {
			wildcardMatched = true
			continue
		}
		if subtle.ConstantTimeCompare([]byte(cand), target) == 1 {
			exactMatched = true
		}
	}
	if exactMatched {
		return true, expected
	}
	if wildcardMatched {
		return true, ""
	}
	return false, ""
}

func decodeEd25519PublicKey(raw string) (ed25519.PublicKey, error) {
	s := strings.TrimRight(strings.TrimSpace(raw), "=")
	if s == "" {
		return nil, errors.New("empty public key")
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid ed25519 public key size: %d", len(b))
	}
	return ed25519.PublicKey(b), nil
}

func buildRFC9421SignatureBase(r *http.Request, components []string, sigParams string) ([]byte, error) {
	var buf bytes.Buffer
	buf.Grow(256)
	for _, comp := range components {
		val, err := resolveRFC9421Component(r, comp)
		if err != nil {
			return nil, err
		}
		buf.WriteByte('"')
		buf.WriteString(comp)
		buf.WriteString(`": `)
		buf.WriteString(val)
		buf.WriteByte('\n')
	}
	buf.WriteString(`"@signature-params": `)
	buf.WriteString(sigParams)
	return buf.Bytes(), nil
}

func resolveRFC9421Component(r *http.Request, comp string) (string, error) {
	switch comp {
	case "@method":
		if r.Method == "" {
			return "", errors.New("missing method")
		}
		return strings.ToUpper(r.Method), nil
	case "@authority":
		host := strings.TrimSpace(r.Host)
		if host == "" && r.URL != nil {
			host = strings.TrimSpace(r.URL.Host)
		}
		if host == "" {
			return "", errors.New("missing authority")
		}
		return strings.ToLower(host), nil
	case "@path":
		if r.URL == nil {
			return "/", nil
		}
		p := r.URL.EscapedPath()
		if p == "" {
			return "/", nil
		}
		return p, nil
	case "@scheme":
		if r.URL != nil && r.URL.Scheme != "" {
			return strings.ToLower(r.URL.Scheme), nil
		}
		if r.TLS != nil {
			return "https", nil
		}
		return "http", nil
	case "@query":
		if r.URL == nil || r.URL.RawQuery == "" {
			return "?", nil
		}
		return "?" + r.URL.RawQuery, nil
	default:
		if strings.HasPrefix(comp, "@") {
			return "", fmt.Errorf("unsupported derived component %q", comp)
		}
		vals := r.Header.Values(comp)
		if len(vals) == 0 {
			return "", fmt.Errorf("missing header %q", comp)
		}
		if len(vals) == 1 {
			return strings.TrimSpace(vals[0]), nil
		}
		trimmed := make([]string, len(vals))
		for i, v := range vals {
			trimmed[i] = strings.TrimSpace(v)
		}
		return strings.Join(trimmed, ", "), nil
	}
}

func parseSignatureInputHeader(header string) ([]parsedSigInput, error) {
	members := splitTopLevelComma(header)
	out := make([]parsedSigInput, 0, len(members))
	for _, member := range members {
		member = strings.TrimSpace(member)
		if member == "" {
			continue
		}
		eq := strings.IndexByte(member, '=')
		if eq <= 0 || eq >= len(member)-1 {
			return nil, errors.New("invalid signature-input member")
		}
		label := strings.TrimSpace(member[:eq])
		sigParams := strings.TrimSpace(member[eq+1:])
		if label == "" || !strings.HasPrefix(sigParams, "(") {
			return nil, errors.New("invalid signature-input inner list")
		}
		closeIdx := findMatchingParen(sigParams)
		if closeIdx < 0 {
			return nil, errors.New("unterminated component list")
		}
		comps, err := parseComponentList(sigParams[1:closeIdx])
		if err != nil {
			return nil, err
		}
		parsed := parsedSigInput{
			label:      label,
			sigParams:  sigParams,
			components: comps,
		}
		paramStr := strings.TrimSpace(sigParams[closeIdx+1:])
		if paramStr != "" {
			if !strings.HasPrefix(paramStr, ";") {
				return nil, errors.New("expected semicolon before signature params")
			}
			if err := parseSigParams(paramStr[1:], &parsed); err != nil {
				return nil, err
			}
		}
		out = append(out, parsed)
	}
	return out, nil
}

func parseComponentList(inner string) ([]string, error) {
	var comps []string
	i := 0
	for i < len(inner) {
		for i < len(inner) && (inner[i] == ' ' || inner[i] == '\t') {
			i++
		}
		if i >= len(inner) {
			break
		}
		if inner[i] != '"' {
			return nil, errors.New("component identifier must be quoted")
		}
		val, nextIdx, err := parseQuotedString(inner, i)
		if err != nil {
			return nil, err
		}
		if val == "" {
			return nil, errors.New("empty component identifier")
		}
		comps = append(comps, val)
		i = nextIdx
		// Skip optional component parameters (e.g. ;sf) if any appear before next space.
		for i < len(inner) && inner[i] != ' ' && inner[i] != '\t' {
			if inner[i] == '"' {
				_, next, err := parseQuotedString(inner, i)
				if err != nil {
					return nil, err
				}
				i = next
				continue
			}
			i++
		}
	}
	return comps, nil
}

func parseSigParams(raw string, out *parsedSigInput) error {
	parts := splitTopLevel(raw, ';')
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		eq := strings.IndexByte(part, '=')
		if eq <= 0 || eq >= len(part)-1 {
			return errors.New("invalid signature parameter")
		}
		k := strings.ToLower(strings.TrimSpace(part[:eq]))
		v := strings.TrimSpace(part[eq+1:])
		switch k {
		case "created":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return err
			}
			out.created = n
			out.hasCreated = true
		case "expires":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return err
			}
			out.expires = n
			out.hasExpires = true
		case "keyid":
			if !strings.HasPrefix(v, `"`) {
				return errors.New("keyid must be a quoted string")
			}
			s, nextIdx, err := parseQuotedString(v, 0)
			if err != nil || nextIdx != len(v) {
				return errors.New("invalid keyid string")
			}
			out.keyID = s
		case "alg":
			if !strings.HasPrefix(v, `"`) {
				return errors.New("alg must be a quoted string")
			}
			s, nextIdx, err := parseQuotedString(v, 0)
			if err != nil || nextIdx != len(v) {
				return errors.New("invalid alg string")
			}
			out.alg = s
		case "nonce":
			if !strings.HasPrefix(v, `"`) {
				return errors.New("nonce must be a quoted string")
			}
			s, nextIdx, err := parseQuotedString(v, 0)
			if err != nil || nextIdx != len(v) {
				return errors.New("invalid nonce string")
			}
			out.nonce = s
		}
	}
	return nil
}

func parseSignatureHeader(header string) (map[string][]byte, error) {
	members := splitTopLevelComma(header)
	out := make(map[string][]byte, len(members))
	for _, member := range members {
		member = strings.TrimSpace(member)
		if member == "" {
			continue
		}
		eq := strings.IndexByte(member, '=')
		if eq <= 0 || eq >= len(member)-1 {
			return nil, errors.New("invalid signature member")
		}
		label := strings.TrimSpace(member[:eq])
		val := strings.TrimSpace(member[eq+1:])
		if len(val) < 2 || val[0] != ':' || val[len(val)-1] != ':' {
			return nil, errors.New("signature must be RFC 8941 byte sequence")
		}
		b64 := val[1 : len(val)-1]
		sigBytes, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			sigBytes, err = base64.RawStdEncoding.DecodeString(b64)
			if err != nil {
				return nil, err
			}
		}
		out[label] = sigBytes
	}
	return out, nil
}

func splitTopLevelComma(s string) []string {
	return splitTopLevel(s, ',')
}

func splitTopLevel(s string, sep byte) []string {
	var parts []string
	start := 0
	inQuotes := false
	escaped := false
	parenDepth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuotes {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inQuotes = false
			}
			continue
		}
		switch c {
		case '"':
			inQuotes = true
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		default:
			if c == sep && parenDepth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}

func findMatchingParen(s string) int {
	inQuotes := false
	escaped := false
	for i := 1; i < len(s); i++ {
		c := s[i]
		if inQuotes {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inQuotes = false
			}
			continue
		}
		if c == '"' {
			inQuotes = true
		} else if c == ')' {
			return i
		}
	}
	return -1
}

func parseQuotedString(s string, start int) (string, int, error) {
	if start >= len(s) || s[start] != '"' {
		return "", start, errors.New("expected quote")
	}
	var sb strings.Builder
	escaped := false
	for i := start + 1; i < len(s); i++ {
		c := s[i]
		if escaped {
			sb.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if c == '"' {
			return sb.String(), i + 1, nil
		}
		sb.WriteByte(c)
	}
	return "", start, errors.New("unterminated quoted string")
}

func escapeQuotedString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}
