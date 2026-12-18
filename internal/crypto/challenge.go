package crypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"math"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ProviderAltcha = "altcha-sha256-v1"
	ProviderCap    = "cap-sha256-v1"
	ProviderPowV2  = "wordyeah-pow-v2"
)

var (
	errUseFallback   = errors.New("use json fallback")
	errMalformedJSON = errors.New("malformed json")
	sha256Pool       = sync.Pool{New: func() any { return sha256.New() }}
)

type cryptoScratch struct {
	buf                []byte
	b64Src             []byte
	decodeBuf          []byte
	unescBuf           []byte
	sum, inner, sigDec [sha256.Size]byte
	hexOut             [sha256.Size * 2]byte
	ipad, opad         [sha256.BlockSize]byte
	rand8              [8]byte
	powChallenges      [powV2MaxAllowedCount][]byte
	powSolutions       [powV2MaxAllowedCount]flexInt64
}

var scratchPool = sync.Pool{
	New: func() any {
		return &cryptoScratch{
			buf:       make([]byte, 0, 256),
			b64Src:    make([]byte, 0, 512),
			decodeBuf: make([]byte, 0, 512),
			unescBuf:  make([]byte, 0, 256),
		}
	},
}

func getScratch() *cryptoScratch {
	sb := scratchPool.Get().(*cryptoScratch)
	sb.buf = sb.buf[:0]
	sb.b64Src = sb.b64Src[:0]
	sb.decodeBuf = sb.decodeBuf[:0]
	sb.unescBuf = sb.unescBuf[:0]
	return sb
}

func putScratch(sb *cryptoScratch) {
	if cap(sb.buf) > 4096 {
		sb.buf = make([]byte, 0, 256)
	} else {
		sb.buf = sb.buf[:0]
	}
	if cap(sb.b64Src) > 16384 {
		sb.b64Src = make([]byte, 0, 512)
	} else {
		sb.b64Src = sb.b64Src[:0]
	}
	if cap(sb.decodeBuf) > 16384 {
		sb.decodeBuf = make([]byte, 0, 512)
	} else {
		sb.decodeBuf = sb.decodeBuf[:0]
	}
	if cap(sb.unescBuf) > 4096 {
		sb.unescBuf = make([]byte, 0, 256)
	} else {
		sb.unescBuf = sb.unescBuf[:0]
	}
	for i := range sb.powChallenges {
		sb.powChallenges[i] = nil
		sb.powSolutions[i] = flexInt64{}
	}
	scratchPool.Put(sb)
}

const (
	maxActionLen      = 64
	maxPayloadHashLen = 64
)

// IssueParams configures a single challenge issuance.
type IssueParams struct {
	Provider    string
	Sitekey     string
	MaxNumber   int
	Difficulty  int
	TTLSeconds  int
	Now         time.Time
	Action      string
	PayloadHash string
}

// IssueOptions aliases IssueParams for challenge issuance callers.
type IssueOptions = IssueParams

// IssuedChallenge represents an issued PoW challenge.
type IssuedChallenge struct {
	ChallengeID string         `json:"challenge_id"`
	Provider    string         `json:"provider"`
	ExpiresAt   int64          `json:"expires_at"`
	Action      string         `json:"action,omitempty"`
	Challenge   map[string]any `json:"challenge"`
}

// VerifyResult captures the outcome of cryptographic + PoW verification.
type VerifyResult struct {
	Valid            bool
	Reason           string
	ChallengeID      string
	Provider         string
	Sitekey          string
	Action           string
	PayloadHash      string
	ReplayKey        string
	ExpiresAt        int64
	SolveMs          int64
	SolvedNumber     int64
	SolvedDifficulty int
}

func isActionByte(c byte) bool {
	return (c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') ||
		c == '.' || c == '_' || c == ':' || c == '-'
}

// SanitizeAction validates and normalizes an action binding identifier
// (max 64 ASCII chars matching [a-zA-Z0-9._:-]). Invalid values return "".
func SanitizeAction(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) == 0 || len(s) > maxActionLen {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if !isActionByte(s[i]) {
			return ""
		}
	}
	return s
}

// SanitizePayloadHash validates and normalizes a hex payload hash binding
// (max 64 hex chars, normalized to lowercase). Invalid values return "".
func SanitizePayloadHash(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) == 0 || len(s) > maxPayloadHashLen {
		return ""
	}
	hasUpper := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
		case c >= 'A' && c <= 'F':
			hasUpper = true
		default:
			return ""
		}
	}
	if !hasUpper {
		return s
	}
	var buf [maxPayloadHashLen]byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'F' {
			c += 'a' - 'A'
		}
		buf[i] = c
	}
	return string(buf[:len(s)])
}

// flexInt64 unmarshals a JSON integer or string-encoded integer without allocating.
type flexInt64 struct {
	val int64
	set bool
}

func (f *flexInt64) UnmarshalJSON(data []byte) error {
	b := bytes.TrimSpace(data)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		f.val = 0
		f.set = false
		return nil
	}
	if b[0] == '"' {
		if len(b) < 2 || b[len(b)-1] != '"' {
			return errors.New("invalid quoted integer")
		}
		b = bytes.TrimSpace(b[1 : len(b)-1])
	}
	v, ok := parseBytesInt64(b)
	if !ok {
		f.val = 0
		f.set = false
		return nil
	}
	f.val = v
	f.set = true
	return nil
}

func parseBytesInt64(b []byte) (int64, bool) {
	if len(b) == 0 {
		return 0, false
	}
	neg := false
	i := 0
	if b[0] == '-' {
		neg = true
		i = 1
	} else if b[0] == '+' {
		i = 1
	}
	if i >= len(b) {
		return 0, false
	}
	var acc uint64
	const maxPos = uint64(math.MaxInt64)
	const maxNeg = uint64(math.MaxInt64) + 1
	limit := maxPos
	if neg {
		limit = maxNeg
	}
	for ; i < len(b); i++ {
		c := b[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		d := uint64(c - '0')
		if acc > (limit-d)/10 {
			return 0, false
		}
		acc = acc*10 + d
	}
	if neg {
		if acc == maxNeg {
			return math.MinInt64, true
		}
		return -int64(acc), true
	}
	return int64(acc), true
}

type altchaVerifyWire struct {
	Algorithm string    `json:"algorithm"`
	Challenge string    `json:"challenge"`
	Salt      string    `json:"salt"`
	Signature string    `json:"signature"`
	Number    flexInt64 `json:"number"`
	MaxNumber flexInt64 `json:"maxnumber"`
	Took      flexInt64 `json:"took"`
	SolveMs   flexInt64 `json:"solve_ms"`
	ElapsedMs flexInt64 `json:"elapsed_ms"`
}

type capVerifyWire struct {
	Token      string    `json:"token"`
	Salt       string    `json:"salt"`
	Signature  string    `json:"signature"`
	Difficulty flexInt64 `json:"difficulty"`
	ExpiresAt  flexInt64 `json:"expires_at"`
	Nonce      flexInt64 `json:"nonce"`
	Took       flexInt64 `json:"took"`
	SolveMs    flexInt64 `json:"solve_ms"`
	ElapsedMs  flexInt64 `json:"elapsed_ms"`
}

// parsedToken holds zero-alloc byte slices into sb.decodeBuf / sb.unescBuf.
type parsedToken struct {
	algorithm  []byte
	provider   []byte
	challenge  []byte
	salt       []byte
	signature  []byte
	token      []byte
	number     flexInt64
	maxNumber  flexInt64
	difficulty flexInt64
	expiresAt  flexInt64
	nonce      flexInt64
	version    flexInt64
	count      flexInt64
	subMax     flexInt64
	took       flexInt64
	solveMs    flexInt64
	elapsedMs  flexInt64

	hasChallenge  bool
	hasNumber     bool
	hasNonce      bool
	hasToken      bool
	hasChallenges bool
	hasSolutions  bool
	challengeCnt  int
	solutionCnt   int
}

type saltMeta struct {
	expires     int64
	hasExp      bool
	sitekey     []byte
	action      []byte
	hasAction   bool
	payloadHash []byte
	hasPH       bool
	maxNum      int64
	hasMaxNum   bool
	count       int
	hasCount    bool
	subMax      int
	hasSubMax   bool
}

// Service issues and verifies ALTCHA, Cap.js, and PoW v2 challenges.
type Service struct {
	keys     *KeyRing
	edgeKeys [][]byte
	hmacPool sync.Pool
}

// NewService constructs a challenge Service backed by KeyRing.
func NewService(keys *KeyRing) *Service {
	s := &Service{keys: keys}
	if keys != nil {
		s.edgeKeys = keys.DeriveKeys("wordyeah-edge-shield-v1")
	}
	if keys != nil && len(keys.primary) > 0 {
		secret := keys.primary
		s.hmacPool = sync.Pool{
			New: func() any {
				return hmac.New(sha256.New, secret)
			},
		}
	}
	return s
}

// EdgeKeys returns pre-derived domain-separated signing/verification keys for the edge shield.
func (s *Service) EdgeKeys() [][]byte {
	if s == nil {
		return nil
	}
	return s.edgeKeys
}

func (s *Service) signPrimaryInto(dst []byte, sb *cryptoScratch, h hash.Hash, msg []byte) {
	if s.hmacPool.New != nil {
		mac := s.hmacPool.Get().(hash.Hash)
		mac.Reset()
		_, _ = mac.Write(msg)
		mac.Sum(dst[:0])
		mac.Reset()
		s.hmacPool.Put(mac)
		return
	}
	hmacSHA256Into(h, sb, s.keys.primary, msg)
	copy(dst[:sha256.Size], sb.sum[:])
}

const upperHexDigits = "0123456789ABCDEF"

// appendQueryEscaped matches url.QueryEscape byte-for-byte with zero allocations.
func appendQueryEscaped(dst []byte, s string) []byte {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			dst = append(dst, c)
		} else if c == ' ' {
			dst = append(dst, '+')
		} else {
			dst = append(dst, '%', upperHexDigits[c>>4], upperHexDigits[c&0x0f])
		}
	}
	return dst
}

// Issue creates a signed ALTCHA, Cap.js, or PoW v2 challenge.
func (s *Service) Issue(p IssueParams) (*IssuedChallenge, error) {
	now := p.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if p.TTLSeconds <= 0 {
		p.TTLSeconds = 300
	}
	expiresAt := now.Add(time.Duration(p.TTLSeconds) * time.Second).Unix()

	provider := normalizeProviderV2(p.Provider)
	switch provider {
	case ProviderAltcha:
		return s.issueAltcha(p, expiresAt)
	case ProviderCap:
		return s.issueCap(p, expiresAt)
	case ProviderPowV2:
		return s.issuePowV2(p, expiresAt)
	default:
		return nil, fmt.Errorf("unsupported provider: %s", provider)
	}
}

// IssueAltcha issues an altcha-sha256-v1 challenge bound to sitekey.
func (s *Service) IssueAltcha(sitekey string, maxNumber int, ttlSec int, now time.Time) (*IssuedChallenge, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if ttlSec <= 0 {
		ttlSec = 300
	}
	return s.issueAltcha(IssueParams{
		Provider:  ProviderAltcha,
		Sitekey:   sitekey,
		MaxNumber: maxNumber,
	}, now.Add(time.Duration(ttlSec)*time.Second).Unix())
}

// NormalizeProvider normalizes provider aliases to canonical provider names.
func NormalizeProvider(p string) string {
	return normalizeProviderV2(p)
}

func normalizeProviderV2(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	switch p {
	case "", "altcha", ProviderAltcha:
		return ProviderAltcha
	case "cap", ProviderCap:
		return ProviderCap
	case "pow-v2", "powv2", ProviderPowV2:
		return ProviderPowV2
	default:
		return p
	}
}

func (s *Service) issueAltcha(p IssueParams, expiresAt int64) (*IssuedChallenge, error) {
	maxNum := p.MaxNumber
	if maxNum <= 0 {
		maxNum = 50000
	}
	action := SanitizeAction(p.Action)
	payloadHash := SanitizePayloadHash(p.PayloadHash)

	sb := getScratch()
	defer putScratch(sb)

	if _, err := rand.Read(sb.sum[:12]); err != nil {
		return nil, err
	}
	hex.Encode(sb.hexOut[:24], sb.sum[:12])
	sb.buf = append(sb.buf[:0], sb.hexOut[:24]...)
	sb.buf = append(sb.buf, "?expires="...)
	sb.buf = strconv.AppendInt(sb.buf, expiresAt, 10)
	sb.buf = append(sb.buf, "&sitekey="...)
	sb.buf = appendQueryEscaped(sb.buf, p.Sitekey)
	sb.buf = append(sb.buf, "&maxnumber="...)
	sb.buf = strconv.AppendInt(sb.buf, int64(maxNum), 10)
	if action != "" {
		sb.buf = append(sb.buf, "&action="...)
		sb.buf = appendQueryEscaped(sb.buf, action)
	}
	if payloadHash != "" {
		sb.buf = append(sb.buf, "&ph="...)
		sb.buf = appendQueryEscaped(sb.buf, payloadHash)
	}
	saltLen := len(sb.buf)

	solution, err := randomInt64(sb, int64(maxNum))
	if err != nil {
		return nil, fmt.Errorf("random solution: %w", err)
	}

	// Copy salt into arena before appending solution for SHA-256 hashing.
	arenaBuf := append(sb.decodeBuf[:0], sb.buf[:saltLen]...)
	sb.buf = strconv.AppendInt(sb.buf, solution, 10)

	h := sha256Pool.Get().(hash.Hash)
	defer sha256Pool.Put(h)

	h.Reset()
	_, _ = h.Write(sb.buf)
	h.Sum(sb.sum[:0])
	hex.Encode(sb.hexOut[:], sb.sum[:])
	arenaBuf = append(arenaBuf, sb.hexOut[:]...)

	s.signPrimaryInto(sb.sum[:0], sb, h, sb.hexOut[:])
	hex.Encode(sb.hexOut[:], sb.sum[:])
	arenaBuf = append(arenaBuf, sb.hexOut[:]...)
	sb.decodeBuf = arenaBuf

	// Single string allocation for salt + challengeHash + signature.
	arena := string(arenaBuf)
	salt := arena[:saltLen]
	challengeHash := arena[saltLen : saltLen+sha256.Size*2]
	signature := arena[saltLen+sha256.Size*2:]

	return &IssuedChallenge{
		ChallengeID: challengeHash,
		Provider:    ProviderAltcha,
		ExpiresAt:   expiresAt,
		Action:      action,
		Challenge: map[string]any{
			"algorithm": "SHA-256",
			"challenge": challengeHash,
			"maxnumber": maxNum,
			"salt":      salt,
			"signature": signature,
		},
	}, nil
}

func (s *Service) issueCap(p IssueParams, expiresAt int64) (*IssuedChallenge, error) {
	diff := p.Difficulty
	if diff <= 0 {
		diff = 4
	}
	action := SanitizeAction(p.Action)
	payloadHash := SanitizePayloadHash(p.PayloadHash)

	sb := getScratch()
	defer putScratch(sb)
	h := sha256Pool.Get().(hash.Hash)
	defer sha256Pool.Put(h)

	if _, err := rand.Read(sb.sum[:28]); err != nil {
		return nil, err
	}
	// Layout of arenaBuf: [token(32) | salt(variable) | signature(64)]
	hex.Encode(sb.hexOut[:56], sb.sum[:28])
	arenaBuf := append(sb.decodeBuf[:0], sb.hexOut[:32]...)
	saltStart := len(arenaBuf)
	arenaBuf = append(arenaBuf, sb.hexOut[32:56]...)
	arenaBuf = append(arenaBuf, "?sitekey="...)
	arenaBuf = appendQueryEscaped(arenaBuf, p.Sitekey)
	if action != "" {
		arenaBuf = append(arenaBuf, "&action="...)
		arenaBuf = appendQueryEscaped(arenaBuf, action)
	}
	if payloadHash != "" {
		arenaBuf = append(arenaBuf, "&ph="...)
		arenaBuf = appendQueryEscaped(arenaBuf, payloadHash)
	}
	saltEnd := len(arenaBuf)

	// Sign message: token:salt:difficulty:expiresAt:sitekey
	sb.buf = appendCapSignMessageBytes(sb.buf[:0], arenaBuf[:saltStart], arenaBuf[saltStart:saltEnd], diff, expiresAt, []byte(p.Sitekey))

	s.signPrimaryInto(sb.sum[:0], sb, h, sb.buf)
	hex.Encode(sb.hexOut[:], sb.sum[:])
	arenaBuf = append(arenaBuf, sb.hexOut[:]...)
	sb.decodeBuf = arenaBuf

	arena := string(arenaBuf)
	token := arena[:saltStart]
	salt := arena[saltStart:saltEnd]
	signature := arena[saltEnd:]

	return &IssuedChallenge{
		ChallengeID: token,
		Provider:    ProviderCap,
		ExpiresAt:   expiresAt,
		Action:      action,
		Challenge: map[string]any{
			"token":      token,
			"salt":       salt,
			"difficulty": diff,
			"expires_at": expiresAt,
			"signature":  signature,
		},
	}, nil
}

// VerifyPayload decodes rawToken (base64 JSON, raw JSON string, []byte, or map)
// and verifies signature, expiration, and PoW solution without touching replay storage.
func (s *Service) VerifyPayload(rawToken any, requestedProvider string, expectedSitekey string, now time.Time) VerifyResult {
	if now.IsZero() {
		now = time.Now().UTC()
	}

	switch v := rawToken.(type) {
	case string:
		sb := getScratch()
		defer putScratch(sb)
		jsonBytes, ok := decodeTokenStringInto(sb, v)
		if !ok {
			return VerifyResult{Valid: false, Reason: "malformed_payload", Provider: normalizeProviderV2(requestedProvider)}
		}
		return s.verifyJSONBytes(sb, jsonBytes, requestedProvider, expectedSitekey, now)
	case []byte:
		sb := getScratch()
		defer putScratch(sb)
		jsonBytes, ok := decodeTokenStringInto(sb, string(v))
		if !ok {
			return VerifyResult{Valid: false, Reason: "malformed_payload", Provider: normalizeProviderV2(requestedProvider)}
		}
		return s.verifyJSONBytes(sb, jsonBytes, requestedProvider, expectedSitekey, now)
	case map[string]any:
		provider := detectProviderFromMap(requestedProvider, v)
		switch provider {
		case ProviderAltcha:
			return s.verifyAltchaMap(v, expectedSitekey, now)
		case ProviderCap:
			return s.verifyCapMap(v, expectedSitekey, now)
		case ProviderPowV2:
			return s.verifyPowV2Map(v, expectedSitekey, now)
		default:
			return VerifyResult{Valid: false, Reason: "unsupported_provider", Provider: provider}
		}
	default:
		return VerifyResult{Valid: false, Reason: "malformed_payload", Provider: normalizeProviderV2(requestedProvider)}
	}
}

func (s *Service) verifyJSONBytes(sb *cryptoScratch, jsonBytes []byte, requestedProvider, expectedSitekey string, now time.Time) VerifyResult {
	var pt parsedToken
	err := parseTokenFast(sb, jsonBytes, &pt)
	if err == nil {
		provider := detectProviderFromParsed(requestedProvider, &pt)
		switch provider {
		case ProviderAltcha:
			return s.verifyAltchaParsed(sb, &pt, expectedSitekey, now)
		case ProviderCap:
			return s.verifyCapParsed(sb, &pt, expectedSitekey, now)
		case ProviderPowV2:
			return s.verifyPowV2Parsed(sb, &pt, expectedSitekey, now)
		default:
			return VerifyResult{Valid: false, Reason: "unsupported_provider", Provider: provider}
		}
	}
	if !errors.Is(err, errUseFallback) {
		return VerifyResult{Valid: false, Reason: "malformed_payload", Provider: normalizeProviderV2(requestedProvider)}
	}
	return s.verifyJSONFallback(sb, jsonBytes, requestedProvider, expectedSitekey, now)
}

func (s *Service) verifyJSONFallback(sb *cryptoScratch, jsonBytes []byte, requestedProvider, expectedSitekey string, now time.Time) VerifyResult {
	provider := detectProviderFromJSON(requestedProvider, jsonBytes)
	switch provider {
	case ProviderAltcha:
		var w altchaVerifyWire
		if err := json.Unmarshal(jsonBytes, &w); err != nil {
			return VerifyResult{Valid: false, Reason: "malformed_payload", Provider: ProviderAltcha}
		}
		return s.verifyAltchaWire(sb, &w, expectedSitekey, now)
	case ProviderCap:
		var w capVerifyWire
		if err := json.Unmarshal(jsonBytes, &w); err != nil {
			return VerifyResult{Valid: false, Reason: "malformed_payload", Provider: ProviderCap}
		}
		return s.verifyCapWire(sb, &w, expectedSitekey, now)
	case ProviderPowV2:
		var w powV2VerifyWire
		if err := json.Unmarshal(jsonBytes, &w); err != nil {
			return VerifyResult{Valid: false, Reason: "malformed_payload", Provider: ProviderPowV2}
		}
		return s.verifyPowV2Wire(sb, &w, expectedSitekey, now)
	default:
		return VerifyResult{Valid: false, Reason: "unsupported_provider", Provider: provider}
	}
}

func decodeTokenStringInto(sb *cryptoScratch, raw string) ([]byte, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, false
	}
	if s[0] == '{' {
		if s[len(s)-1] != '}' {
			return nil, false
		}
		sb.decodeBuf = append(sb.decodeBuf[:0], s...)
		return sb.decodeBuf, true
	}

	sb.b64Src = append(sb.b64Src[:0], s...)
	var encodings [4]*base64.Encoding
	hasURL := strings.IndexByte(s, '-') >= 0 || strings.IndexByte(s, '_') >= 0
	if hasURL {
		if len(s)%4 == 0 {
			encodings = [4]*base64.Encoding{base64.URLEncoding, base64.RawURLEncoding, base64.StdEncoding, base64.RawStdEncoding}
		} else {
			encodings = [4]*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding}
		}
	} else {
		if len(s)%4 == 0 {
			encodings = [4]*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding}
		} else {
			encodings = [4]*base64.Encoding{base64.RawStdEncoding, base64.StdEncoding, base64.RawURLEncoding, base64.URLEncoding}
		}
	}

	for _, enc := range encodings {
		maxLen := enc.DecodedLen(len(sb.b64Src))
		if cap(sb.decodeBuf) < maxLen {
			sb.decodeBuf = make([]byte, maxLen)
		} else {
			sb.decodeBuf = sb.decodeBuf[:maxLen]
		}
		n, err := enc.Decode(sb.decodeBuf, sb.b64Src)
		if err != nil {
			continue
		}
		trimmed := bytes.TrimSpace(sb.decodeBuf[:n])
		if len(trimmed) >= 2 && trimmed[0] == '{' && trimmed[len(trimmed)-1] == '}' {
			return trimmed, true
		}
	}
	return nil, false
}

func parseTokenFast(sb *cryptoScratch, b []byte, pt *parsedToken) error {
	i := skipWS(b, 0)
	if i >= len(b) || b[i] != '{' {
		return errMalformedJSON
	}
	i = skipWS(b, i+1)
	if i < len(b) && b[i] == '}' {
		if skipWS(b, i+1) != len(b) {
			return errMalformedJSON
		}
		return nil
	}

	for {
		key, next, err := scanJSONString(sb, b, i)
		if err != nil {
			return err
		}
		i = skipWS(b, next)
		if i >= len(b) || b[i] != ':' {
			return errMalformedJSON
		}
		i = skipWS(b, i+1)
		if i >= len(b) {
			return errMalformedJSON
		}

		if err := parseFieldValue(sb, b, &i, key, pt); err != nil {
			return err
		}

		i = skipWS(b, i)
		if i >= len(b) {
			return errMalformedJSON
		}
		if b[i] == '}' {
			if skipWS(b, i+1) != len(b) {
				return errMalformedJSON
			}
			return nil
		}
		if b[i] != ',' {
			return errMalformedJSON
		}
		i = skipWS(b, i+1)
		if i >= len(b) || b[i] == '}' {
			return errMalformedJSON
		}
	}
}

func parseFieldValue(sb *cryptoScratch, b []byte, idx *int, key []byte, pt *parsedToken) error {
	i := *idx
	switch string(key) {
	case "algorithm":
		val, next, err := scanStringOrNull(sb, b, i)
		if err != nil {
			return err
		}
		pt.algorithm = val
		*idx = next
	case "provider":
		val, next, err := scanStringOrNull(sb, b, i)
		if err != nil {
			return err
		}
		pt.provider = val
		*idx = next
	case "challenge":
		val, next, err := scanStringOrNull(sb, b, i)
		if err != nil {
			return err
		}
		pt.challenge = val
		pt.hasChallenge = true
		*idx = next
	case "salt":
		val, next, err := scanStringOrNull(sb, b, i)
		if err != nil {
			return err
		}
		pt.salt = val
		*idx = next
	case "signature":
		val, next, err := scanStringOrNull(sb, b, i)
		if err != nil {
			return err
		}
		pt.signature = val
		*idx = next
	case "token":
		val, next, err := scanStringOrNull(sb, b, i)
		if err != nil {
			return err
		}
		pt.token = val
		pt.hasToken = true
		*idx = next
	case "number":
		f, next, err := scanFlexInt64(sb, b, i)
		if err != nil {
			return err
		}
		pt.number = f
		pt.hasNumber = true
		*idx = next
	case "maxnumber":
		f, next, err := scanFlexInt64(sb, b, i)
		if err != nil {
			return err
		}
		pt.maxNumber = f
		*idx = next
	case "difficulty":
		f, next, err := scanFlexInt64(sb, b, i)
		if err != nil {
			return err
		}
		pt.difficulty = f
		*idx = next
	case "expires_at":
		f, next, err := scanFlexInt64(sb, b, i)
		if err != nil {
			return err
		}
		pt.expiresAt = f
		*idx = next
	case "nonce":
		f, next, err := scanFlexInt64(sb, b, i)
		if err != nil {
			return err
		}
		pt.nonce = f
		pt.hasNonce = true
		*idx = next
	case "version":
		f, next, err := scanFlexInt64(sb, b, i)
		if err != nil {
			return err
		}
		pt.version = f
		*idx = next
	case "count":
		f, next, err := scanFlexInt64(sb, b, i)
		if err != nil {
			return err
		}
		pt.count = f
		*idx = next
	case "submax":
		f, next, err := scanFlexInt64(sb, b, i)
		if err != nil {
			return err
		}
		pt.subMax = f
		*idx = next
	case "took":
		f, next, err := scanFlexInt64(sb, b, i)
		if err != nil {
			return err
		}
		pt.took = f
		*idx = next
	case "solve_ms":
		f, next, err := scanFlexInt64(sb, b, i)
		if err != nil {
			return err
		}
		pt.solveMs = f
		*idx = next
	case "elapsed_ms":
		f, next, err := scanFlexInt64(sb, b, i)
		if err != nil {
			return err
		}
		pt.elapsedMs = f
		*idx = next
	case "challenges":
		n, next, err := scanStringArrayInto(sb, b, i, &sb.powChallenges)
		if err != nil {
			return err
		}
		pt.challengeCnt = n
		pt.hasChallenges = true
		*idx = next
	case "solutions":
		n, next, err := scanFlexIntArrayInto(sb, b, i, &sb.powSolutions)
		if err != nil {
			return err
		}
		pt.solutionCnt = n
		pt.hasSolutions = true
		*idx = next
	default:
		next, err := skipSimpleJSONValue(sb, b, i)
		if err != nil {
			return err
		}
		*idx = next
	}
	return nil
}

func skipWS(b []byte, i int) int {
	for i < len(b) {
		switch b[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func scanJSONString(sb *cryptoScratch, b []byte, i int) ([]byte, int, error) {
	if i >= len(b) || b[i] != '"' {
		return nil, i, errMalformedJSON
	}
	start := i + 1
	for j := start; j < len(b); j++ {
		c := b[j]
		if c == '"' {
			return b[start:j], j + 1, nil
		}
		if c == '\\' {
			return scanEscapedJSONString(sb, b, start, j)
		}
		if c < 0x20 {
			return nil, j, errMalformedJSON
		}
	}
	return nil, len(b), errMalformedJSON
}

// scanEscapedJSONString decodes common ASCII escapes (including Go's \u0026 for '&')
// into sb.unescBuf with zero heap allocations, falling back only for non-ASCII \uXXXX.
func scanEscapedJSONString(sb *cryptoScratch, b []byte, start, escPos int) ([]byte, int, error) {
	outStart := len(sb.unescBuf)
	sb.unescBuf = append(sb.unescBuf, b[start:escPos]...)
	j := escPos
	for j < len(b) {
		c := b[j]
		if c == '"' {
			return sb.unescBuf[outStart:], j + 1, nil
		}
		if c < 0x20 {
			return nil, j, errMalformedJSON
		}
		if c != '\\' {
			sb.unescBuf = append(sb.unescBuf, c)
			j++
			continue
		}
		j++
		if j >= len(b) {
			return nil, j, errMalformedJSON
		}
		switch b[j] {
		case '"', '\\', '/':
			sb.unescBuf = append(sb.unescBuf, b[j])
			j++
		case 'b':
			sb.unescBuf = append(sb.unescBuf, '\b')
			j++
		case 'f':
			sb.unescBuf = append(sb.unescBuf, '\f')
			j++
		case 'n':
			sb.unescBuf = append(sb.unescBuf, '\n')
			j++
		case 'r':
			sb.unescBuf = append(sb.unescBuf, '\r')
			j++
		case 't':
			sb.unescBuf = append(sb.unescBuf, '\t')
			j++
		case 'u':
			if j+4 >= len(b) {
				return nil, j, errMalformedJSON
			}
			d0, ok0 := hexVal(b[j+1])
			d1, ok1 := hexVal(b[j+2])
			d2, ok2 := hexVal(b[j+3])
			d3, ok3 := hexVal(b[j+4])
			if !ok0 || !ok1 || !ok2 || !ok3 {
				return nil, j, errMalformedJSON
			}
			if d0 != 0 || d1 != 0 || d2 >= 8 {
				return nil, j, errUseFallback
			}
			sb.unescBuf = append(sb.unescBuf, (d2<<4)|d3)
			j += 5
		default:
			return nil, j, errMalformedJSON
		}
	}
	return nil, len(b), errMalformedJSON
}

func scanStringOrNull(sb *cryptoScratch, b []byte, i int) ([]byte, int, error) {
	if i < len(b) && b[i] == '"' {
		return scanJSONString(sb, b, i)
	}
	if i+4 <= len(b) && string(b[i:i+4]) == "null" {
		return nil, i + 4, nil
	}
	return nil, i, errUseFallback
}

func scanJSONNumber(b []byte, i int) ([]byte, int, error) {
	start := i
	if i < len(b) && b[i] == '-' {
		i++
	}
	if i >= len(b) {
		return nil, i, errMalformedJSON
	}
	if b[i] == '0' {
		i++
	} else if b[i] >= '1' && b[i] <= '9' {
		for i < len(b) && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	} else {
		return nil, i, errMalformedJSON
	}
	if i < len(b) && b[i] == '.' {
		i++
		if i >= len(b) || b[i] < '0' || b[i] > '9' {
			return nil, i, errMalformedJSON
		}
		for i < len(b) && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	}
	if i < len(b) && (b[i] == 'e' || b[i] == 'E') {
		i++
		if i < len(b) && (b[i] == '+' || b[i] == '-') {
			i++
		}
		if i >= len(b) || b[i] < '0' || b[i] > '9' {
			return nil, i, errMalformedJSON
		}
		for i < len(b) && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	}
	return b[start:i], i, nil
}

func scanFlexInt64(sb *cryptoScratch, b []byte, i int) (flexInt64, int, error) {
	if i >= len(b) {
		return flexInt64{}, i, errMalformedJSON
	}
	switch b[i] {
	case '"':
		s, next, err := scanJSONString(sb, b, i)
		if err != nil {
			return flexInt64{}, next, err
		}
		v, ok := parseBytesInt64(bytes.TrimSpace(s))
		if !ok {
			return flexInt64{}, next, nil
		}
		return flexInt64{val: v, set: true}, next, nil
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		num, next, err := scanJSONNumber(b, i)
		if err != nil {
			return flexInt64{}, next, err
		}
		v, ok := parseBytesInt64(num)
		if !ok {
			return flexInt64{}, next, nil
		}
		return flexInt64{val: v, set: true}, next, nil
	default:
		next, err := skipSimpleJSONValue(sb, b, i)
		return flexInt64{}, next, err
	}
}

func scanStringArrayInto(sb *cryptoScratch, b []byte, i int, dst *[powV2MaxAllowedCount][]byte) (int, int, error) {
	if i >= len(b) || b[i] != '[' {
		return 0, i, errUseFallback
	}
	i = skipWS(b, i+1)
	if i < len(b) && b[i] == ']' {
		return 0, i + 1, nil
	}
	n := 0
	for {
		if n >= len(dst) {
			return 0, i, errUseFallback
		}
		val, next, err := scanJSONString(sb, b, i)
		if err != nil {
			return 0, next, err
		}
		dst[n] = val
		n++
		i = skipWS(b, next)
		if i >= len(b) {
			return 0, i, errMalformedJSON
		}
		if b[i] == ']' {
			return n, i + 1, nil
		}
		if b[i] != ',' {
			return 0, i, errMalformedJSON
		}
		i = skipWS(b, i+1)
	}
}

func scanFlexIntArrayInto(sb *cryptoScratch, b []byte, i int, dst *[powV2MaxAllowedCount]flexInt64) (int, int, error) {
	if i >= len(b) || b[i] != '[' {
		return 0, i, errUseFallback
	}
	i = skipWS(b, i+1)
	if i < len(b) && b[i] == ']' {
		return 0, i + 1, nil
	}
	n := 0
	for {
		if n >= len(dst) {
			return 0, i, errUseFallback
		}
		val, next, err := scanFlexInt64(sb, b, i)
		if err != nil {
			return 0, next, err
		}
		dst[n] = val
		n++
		i = skipWS(b, next)
		if i >= len(b) {
			return 0, i, errMalformedJSON
		}
		if b[i] == ']' {
			return n, i + 1, nil
		}
		if b[i] != ',' {
			return 0, i, errMalformedJSON
		}
		i = skipWS(b, i+1)
	}
}

func skipSimpleJSONValue(sb *cryptoScratch, b []byte, i int) (int, error) {
	return skipJSONValueDepth(sb, b, i, 0)
}

func skipJSONValueDepth(sb *cryptoScratch, b []byte, i int, depth int) (int, error) {
	if depth > 8 {
		return i, errUseFallback
	}
	if i >= len(b) {
		return i, errMalformedJSON
	}
	switch b[i] {
	case '"':
		_, next, err := scanJSONString(sb, b, i)
		return next, err
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		_, next, err := scanJSONNumber(b, i)
		return next, err
	case 't':
		if i+4 <= len(b) && string(b[i:i+4]) == "true" {
			return i + 4, nil
		}
		return i, errMalformedJSON
	case 'f':
		if i+5 <= len(b) && string(b[i:i+5]) == "false" {
			return i + 5, nil
		}
		return i, errMalformedJSON
	case 'n':
		if i+4 <= len(b) && string(b[i:i+4]) == "null" {
			return i + 4, nil
		}
		return i, errMalformedJSON
	case '{':
		i = skipWS(b, i+1)
		if i < len(b) && b[i] == '}' {
			return i + 1, nil
		}
		for {
			_, next, err := scanJSONString(sb, b, i)
			if err != nil {
				return next, err
			}
			i = skipWS(b, next)
			if i >= len(b) || b[i] != ':' {
				return i, errMalformedJSON
			}
			i = skipWS(b, i+1)
			end, err := skipJSONValueDepth(sb, b, i, depth+1)
			if err != nil {
				return end, err
			}
			i = skipWS(b, end)
			if i >= len(b) {
				return i, errMalformedJSON
			}
			if b[i] == '}' {
				return i + 1, nil
			}
			if b[i] != ',' {
				return i, errMalformedJSON
			}
			i = skipWS(b, i+1)
			if i >= len(b) || b[i] == '}' {
				return i, errMalformedJSON
			}
		}
	case '[':
		i = skipWS(b, i+1)
		if i < len(b) && b[i] == ']' {
			return i + 1, nil
		}
		for {
			end, err := skipJSONValueDepth(sb, b, i, depth+1)
			if err != nil {
				return end, err
			}
			i = skipWS(b, end)
			if i >= len(b) {
				return i, errMalformedJSON
			}
			if b[i] == ']' {
				return i + 1, nil
			}
			if b[i] != ',' {
				return i, errMalformedJSON
			}
			i = skipWS(b, i+1)
			if i >= len(b) || b[i] == ']' {
				return i, errMalformedJSON
			}
		}
	default:
		return i, errMalformedJSON
	}
}

var (
	keyChallenges = []byte(`"challenges"`)
	keySolutions  = []byte(`"solutions"`)
	valPowV2      = []byte(`"wordyeah-pow-v2"`)
	keyNonce      = []byte(`"nonce"`)
	keyToken      = []byte(`"token"`)
	keyChallenge  = []byte(`"challenge"`)
	keyNumber     = []byte(`"number"`)
)

func detectProviderFromParsed(requested string, pt *parsedToken) string {
	if pt.hasChallenges || pt.hasSolutions || (pt.version.set && pt.version.val == 2) {
		return ProviderPowV2
	}
	if len(pt.provider) > 0 && bytes.EqualFold(bytes.TrimSpace(pt.provider), []byte(ProviderPowV2)) {
		return ProviderPowV2
	}
	if pt.hasNonce && pt.hasToken {
		return ProviderCap
	}
	if pt.hasChallenge && pt.hasNumber {
		return ProviderAltcha
	}
	return normalizeProviderV2(requested)
}

func detectProviderFromJSON(requested string, jsonBytes []byte) string {
	if bytes.Contains(jsonBytes, keyChallenges) || bytes.Contains(jsonBytes, keySolutions) || bytes.Contains(jsonBytes, valPowV2) {
		return ProviderPowV2
	}
	if bytes.Contains(jsonBytes, keyNonce) && bytes.Contains(jsonBytes, keyToken) {
		return ProviderCap
	}
	if bytes.Contains(jsonBytes, keyChallenge) && bytes.Contains(jsonBytes, keyNumber) {
		return ProviderAltcha
	}
	return normalizeProviderV2(requested)
}

func detectProviderFromMap(requested string, decoded map[string]any) string {
	if _, hasChallenges := decoded["challenges"]; hasChallenges {
		return ProviderPowV2
	}
	if _, hasSolutions := decoded["solutions"]; hasSolutions {
		return ProviderPowV2
	}
	if p := strings.TrimSpace(getString(decoded, "provider")); normalizeProviderV2(p) == ProviderPowV2 {
		return ProviderPowV2
	}
	if v, ok := getInt64(decoded, "version"); ok && v == 2 {
		return ProviderPowV2
	}
	if _, hasNonce := decoded["nonce"]; hasNonce {
		if _, hasToken := decoded["token"]; hasToken {
			return ProviderCap
		}
	}
	if _, hasChallenge := decoded["challenge"]; hasChallenge {
		if _, hasNumber := decoded["number"]; hasNumber {
			return ProviderAltcha
		}
	}
	return normalizeProviderV2(requested)
}

func (s *Service) verifyAltchaParsed(sb *cryptoScratch, pt *parsedToken, expectedSitekey string, now time.Time) VerifyResult {
	res := VerifyResult{Provider: ProviderAltcha}

	alg := bytes.TrimSpace(pt.algorithm)
	if len(alg) > 0 && !bytes.EqualFold(alg, []byte("SHA-256")) {
		res.Reason = "invalid_parameters"
		return res
	}
	challenge := bytes.TrimSpace(pt.challenge)
	salt := bytes.TrimSpace(pt.salt)
	signature := bytes.TrimSpace(pt.signature)
	if len(challenge) == 0 || len(salt) == 0 || len(signature) == 0 || !pt.number.set {
		res.Reason = "missing_fields"
		return res
	}

	number := pt.number.val
	if number < 0 {
		res.ChallengeID = string(challenge)
		res.Reason = "invalid_number"
		return res
	}
	if pt.maxNumber.set && (pt.maxNumber.val < 0 || number > pt.maxNumber.val) {
		res.ChallengeID = string(challenge)
		res.Reason = "invalid_number"
		return res
	}

	h := sha256Pool.Get().(hash.Hash)
	defer sha256Pool.Put(h)

	if !verifyKeyRingPooledBytes(h, sb, s.keys, challenge, signature) {
		res.ChallengeID = string(challenge)
		res.Reason = "invalid_signature"
		return res
	}

	meta, err := parseSaltQueryBytes(salt)
	if err != nil || !meta.hasExp {
		res.ChallengeID = string(challenge)
		res.Reason = "invalid_parameters"
		return res
	}
	if meta.hasMaxNum && (meta.maxNum < 0 || number > meta.maxNum) {
		res.ChallengeID = string(challenge)
		res.Reason = "invalid_number"
		return res
	}
	if expectedSitekey != "" && (len(meta.sitekey) == 0 || !constantTimeEqualBytesString(meta.sitekey, expectedSitekey)) {
		res.ChallengeID = string(challenge)
		res.Reason = "invalid_parameters"
		return res
	}
	if now.Unix() > meta.expires {
		res.ChallengeID = string(challenge)
		res.Reason = "challenge_expired"
		return res
	}

	sb.buf = append(sb.buf[:0], salt...)
	sb.buf = strconv.AppendInt(sb.buf, number, 10)
	h.Reset()
	_, _ = h.Write(sb.buf)
	h.Sum(sb.sum[:0])
	hex.Encode(sb.hexOut[:], sb.sum[:])

	if subtle.ConstantTimeCompare(sb.hexOut[:], challenge) != 1 {
		res.ChallengeID = string(challenge)
		res.Reason = "invalid_solution"
		return res
	}

	res.Valid = true
	res.Reason = "verified"
	res.ChallengeID = string(challenge)
	if len(meta.sitekey) > 0 {
		res.Sitekey = string(meta.sitekey)
	}
	if len(meta.action) > 0 {
		res.Action = string(meta.action)
	}
	if len(meta.payloadHash) > 0 {
		res.PayloadHash = string(meta.payloadHash)
	}
	res.ExpiresAt = meta.expires
	res.SolveMs = pickSolveMs(pt.took, pt.solveMs, pt.elapsedMs)
	res.SolvedNumber = number
	res.ReplayKey = buildReplayKey("altcha:", challenge, signature)
	return res
}

func (s *Service) verifyAltchaWire(sb *cryptoScratch, w *altchaVerifyWire, expectedSitekey string, now time.Time) VerifyResult {
	pt := parsedToken{
		algorithm: []byte(w.Algorithm),
		challenge: []byte(w.Challenge),
		salt:      []byte(w.Salt),
		signature: []byte(w.Signature),
		number:    w.Number,
		maxNumber: w.MaxNumber,
		took:      w.Took,
		solveMs:   w.SolveMs,
		elapsedMs: w.ElapsedMs,
	}
	return s.verifyAltchaParsed(sb, &pt, expectedSitekey, now)
}

func (s *Service) verifyAltchaMap(m map[string]any, expectedSitekey string, now time.Time) VerifyResult {
	var w altchaVerifyWire
	w.Algorithm = getString(m, "algorithm")
	w.Challenge = getString(m, "challenge")
	w.Salt = getString(m, "salt")
	w.Signature = getString(m, "signature")
	if v, ok := getInt64(m, "number"); ok {
		w.Number = flexInt64{val: v, set: true}
	}
	if v, ok := getInt64(m, "maxnumber"); ok {
		w.MaxNumber = flexInt64{val: v, set: true}
	}
	if v := extractPayloadSolveMs(m); v > 0 {
		w.SolveMs = flexInt64{val: v, set: true}
	}
	sb := getScratch()
	defer putScratch(sb)
	return s.verifyAltchaWire(sb, &w, expectedSitekey, now)
}

func (s *Service) verifyCapParsed(sb *cryptoScratch, pt *parsedToken, expectedSitekey string, now time.Time) VerifyResult {
	res := VerifyResult{Provider: ProviderCap}

	token := bytes.TrimSpace(pt.token)
	salt := bytes.TrimSpace(pt.salt)
	signature := bytes.TrimSpace(pt.signature)
	if len(token) == 0 || len(salt) == 0 || len(signature) == 0 || !pt.difficulty.set || !pt.expiresAt.set || !pt.nonce.set {
		res.Reason = "missing_fields"
		return res
	}

	difficulty := pt.difficulty.val
	expiresAt := pt.expiresAt.val
	nonce := pt.nonce.val
	if difficulty < 1 || difficulty > 8 || nonce < 0 {
		res.ChallengeID = string(token)
		res.Reason = "invalid_parameters"
		return res
	}

	meta, metaErr := parseSaltQueryBytes(salt)
	var sigSitekey []byte
	if expectedSitekey != "" {
		sigSitekey = []byte(expectedSitekey)
	} else if metaErr == nil {
		sigSitekey = meta.sitekey
	}

	h := sha256Pool.Get().(hash.Hash)
	defer sha256Pool.Put(h)

	sb.buf = appendCapSignMessageBytes(sb.buf[:0], token, salt, int(difficulty), expiresAt, sigSitekey)
	if !verifyKeyRingPooledBytes(h, sb, s.keys, sb.buf, signature) {
		res.ChallengeID = string(token)
		res.Reason = "invalid_signature"
		return res
	}
	if metaErr != nil {
		res.ChallengeID = string(token)
		res.Reason = "invalid_parameters"
		return res
	}
	if expectedSitekey != "" && (len(meta.sitekey) == 0 || !constantTimeEqualBytesString(meta.sitekey, expectedSitekey)) {
		res.ChallengeID = string(token)
		res.Reason = "invalid_parameters"
		return res
	}
	if now.Unix() > expiresAt {
		res.ChallengeID = string(token)
		res.Reason = "challenge_expired"
		return res
	}

	sb.buf = append(sb.buf[:0], token...)
	sb.buf = append(sb.buf, ':')
	sb.buf = append(sb.buf, salt...)
	sb.buf = append(sb.buf, ':')
	sb.buf = strconv.AppendInt(sb.buf, nonce, 10)
	h.Reset()
	_, _ = h.Write(sb.buf)
	h.Sum(sb.sum[:0])
	hex.Encode(sb.hexOut[:], sb.sum[:])

	for i := 0; i < int(difficulty); i++ {
		if sb.hexOut[i] != '0' {
			res.ChallengeID = string(token)
			res.Reason = "invalid_pow_solution"
			return res
		}
	}

	res.Valid = true
	res.Reason = "verified"
	res.ChallengeID = string(token)
	if len(meta.sitekey) > 0 {
		res.Sitekey = string(meta.sitekey)
	}
	if len(meta.action) > 0 {
		res.Action = string(meta.action)
	}
	if len(meta.payloadHash) > 0 {
		res.PayloadHash = string(meta.payloadHash)
	}
	res.ExpiresAt = expiresAt
	res.SolveMs = pickSolveMs(pt.took, pt.solveMs, pt.elapsedMs)
	res.SolvedDifficulty = int(difficulty)
	res.ReplayKey = buildReplayKey("cap:", token, signature)
	return res
}

func (s *Service) verifyCapWire(sb *cryptoScratch, w *capVerifyWire, expectedSitekey string, now time.Time) VerifyResult {
	pt := parsedToken{
		token:      []byte(w.Token),
		salt:       []byte(w.Salt),
		signature:  []byte(w.Signature),
		difficulty: w.Difficulty,
		expiresAt:  w.ExpiresAt,
		nonce:      w.Nonce,
		took:       w.Took,
		solveMs:    w.SolveMs,
		elapsedMs:  w.ElapsedMs,
	}
	return s.verifyCapParsed(sb, &pt, expectedSitekey, now)
}

func (s *Service) verifyCapMap(m map[string]any, expectedSitekey string, now time.Time) VerifyResult {
	var w capVerifyWire
	w.Token = getString(m, "token")
	w.Salt = getString(m, "salt")
	w.Signature = getString(m, "signature")
	if v, ok := getInt64(m, "difficulty"); ok {
		w.Difficulty = flexInt64{val: v, set: true}
	}
	if v, ok := getInt64(m, "expires_at"); ok {
		w.ExpiresAt = flexInt64{val: v, set: true}
	}
	if v, ok := getInt64(m, "nonce"); ok {
		w.Nonce = flexInt64{val: v, set: true}
	}
	if v := extractPayloadSolveMs(m); v > 0 {
		w.SolveMs = flexInt64{val: v, set: true}
	}
	sb := getScratch()
	defer putScratch(sb)
	return s.verifyCapWire(sb, &w, expectedSitekey, now)
}

func buildReplayKey(prefix string, partA, partB []byte) string {
	var b strings.Builder
	b.Grow(len(prefix) + len(partA) + 1 + len(partB))
	b.WriteString(prefix)
	b.Write(partA)
	b.WriteByte(':')
	b.Write(partB)
	return b.String()
}

func pickSolveMs(took, solveMs, elapsedMs flexInt64) int64 {
	if took.set && took.val > 0 {
		return took.val
	}
	if solveMs.set && solveMs.val > 0 {
		return solveMs.val
	}
	if elapsedMs.set && elapsedMs.val > 0 {
		return elapsedMs.val
	}
	return 0
}

func extractPayloadSolveMs(m map[string]any) int64 {
	for _, key := range []string{"took", "solve_ms", "elapsed_ms"} {
		if v, ok := getInt64(m, key); ok && v > 0 {
			return v
		}
	}
	return 0
}

func parseSaltQueryBytes(salt []byte) (saltMeta, error) {
	var m saltMeta
	idx := bytes.IndexByte(salt, '?')
	if idx < 0 {
		return m, errors.New("salt missing query params")
	}
	q := salt[idx+1:]
	for len(q) > 0 {
		var pair []byte
		if amp := bytes.IndexByte(q, '&'); amp >= 0 {
			pair = q[:amp]
			q = q[amp+1:]
		} else {
			pair = q
			q = nil
		}
		eq := bytes.IndexByte(pair, '=')
		if eq < 0 {
			continue
		}
		k, v := pair[:eq], pair[eq+1:]
		switch string(k) {
		case "expires":
			if !m.hasExp {
				exp, ok := parseBytesInt64(bytes.TrimSpace(v))
				if !ok {
					return m, errors.New("invalid expires")
				}
				m.expires, m.hasExp = exp, true
			}
		case "sitekey":
			if len(m.sitekey) == 0 {
				if bytes.IndexByte(v, '%') >= 0 || bytes.IndexByte(v, '+') >= 0 {
					u, uErr := url.QueryUnescape(string(v))
					if uErr != nil {
						return m, uErr
					}
					m.sitekey = []byte(strings.TrimSpace(u))
				} else {
					m.sitekey = bytes.TrimSpace(v)
				}
			}
		case "maxnumber":
			if !m.hasMaxNum {
				mn, ok := parseBytesInt64(bytes.TrimSpace(v))
				if !ok {
					return m, errors.New("invalid maxnumber")
				}
				m.maxNum, m.hasMaxNum = mn, true
			}
		case "count":
			if !m.hasCount {
				c, ok := parseBytesInt64(bytes.TrimSpace(v))
				if !ok {
					return m, errors.New("invalid count")
				}
				m.count, m.hasCount = int(c), true
			}
		case "submax":
			if !m.hasSubMax {
				sm, ok := parseBytesInt64(bytes.TrimSpace(v))
				if !ok {
					return m, errors.New("invalid submax")
				}
				m.subMax, m.hasSubMax = int(sm), true
			}
		case "action":
			if m.hasAction {
				return m, errors.New("duplicate action")
			}
			m.hasAction = true
			actBytes, actErr := parseSaltActionBytes(v)
			if actErr != nil {
				return m, actErr
			}
			m.action = actBytes
		case "ph":
			if m.hasPH {
				return m, errors.New("duplicate ph")
			}
			m.hasPH = true
			phBytes, phErr := parseSaltPayloadHashBytes(v)
			if phErr != nil {
				return m, phErr
			}
			m.payloadHash = phBytes
		}
	}
	return m, nil
}

func parseSaltActionBytes(v []byte) ([]byte, error) {
	v = bytes.TrimSpace(v)
	if len(v) == 0 {
		return nil, nil
	}
	if bytes.IndexByte(v, '%') >= 0 || bytes.IndexByte(v, '+') >= 0 {
		u, err := url.QueryUnescape(string(v))
		if err != nil {
			return nil, err
		}
		act := SanitizeAction(u)
		if act == "" {
			return nil, errors.New("invalid action")
		}
		return []byte(act), nil
	}
	if len(v) > maxActionLen {
		return nil, errors.New("invalid action")
	}
	for i := 0; i < len(v); i++ {
		if !isActionByte(v[i]) {
			return nil, errors.New("invalid action")
		}
	}
	return v, nil
}

func parseSaltPayloadHashBytes(v []byte) ([]byte, error) {
	v = bytes.TrimSpace(v)
	if len(v) == 0 {
		return nil, nil
	}
	if bytes.IndexByte(v, '%') >= 0 || bytes.IndexByte(v, '+') >= 0 {
		u, err := url.QueryUnescape(string(v))
		if err != nil {
			return nil, err
		}
		ph := SanitizePayloadHash(u)
		if ph == "" {
			return nil, errors.New("invalid ph")
		}
		return []byte(ph), nil
	}
	if len(v) > maxPayloadHashLen {
		return nil, errors.New("invalid ph")
	}
	hasUpper := false
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
		case c >= 'A' && c <= 'F':
			hasUpper = true
		default:
			return nil, errors.New("invalid ph")
		}
	}
	if !hasUpper {
		return v, nil
	}
	out := make([]byte, len(v))
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c >= 'A' && c <= 'F' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out, nil
}

func appendCapSignMessage(dst []byte, token, salt string, difficulty int, expiresAt int64, sitekey string) []byte {
	return appendCapSignMessageBytes(dst, []byte(token), []byte(salt), difficulty, expiresAt, []byte(sitekey))
}

func appendCapSignMessageBytes(dst, token, salt []byte, difficulty int, expiresAt int64, sitekey []byte) []byte {
	dst = append(dst, token...)
	dst = append(dst, ':')
	dst = append(dst, salt...)
	dst = append(dst, ':')
	dst = strconv.AppendInt(dst, int64(difficulty), 10)
	dst = append(dst, ':')
	dst = strconv.AppendInt(dst, expiresAt, 10)
	dst = append(dst, ':')
	return append(dst, sitekey...)
}

func randomInt64(sb *cryptoScratch, maxInclusive int64) (int64, error) {
	n := uint64(maxInclusive) + 1
	limit := math.MaxUint64 - (math.MaxUint64 % n)
	for {
		if _, err := rand.Read(sb.rand8[:]); err != nil {
			return 0, err
		}
		v := binary.BigEndian.Uint64(sb.rand8[:])
		if v < limit {
			return int64(v % n), nil
		}
	}
}

func randomHex(nBytes int) (string, error) {
	if nBytes <= sha256.Size {
		sb := getScratch()
		defer putScratch(sb)
		if _, err := rand.Read(sb.sum[:nBytes]); err != nil {
			return "", err
		}
		hex.Encode(sb.hexOut[:nBytes*2], sb.sum[:nBytes])
		return string(sb.hexOut[:nBytes*2]), nil
	}
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func sha256Hex(s string) string {
	sb := getScratch()
	defer putScratch(sb)
	h := sha256Pool.Get().(hash.Hash)
	defer sha256Pool.Put(h)

	sb.buf = append(sb.buf[:0], s...)
	h.Reset()
	_, _ = h.Write(sb.buf)
	h.Sum(sb.sum[:0])
	hex.Encode(sb.hexOut[:], sb.sum[:])
	return string(sb.hexOut[:])
}

func hmacHex(key []byte, message string) string {
	sb := getScratch()
	defer putScratch(sb)
	h := sha256Pool.Get().(hash.Hash)
	defer sha256Pool.Put(h)

	sb.buf = append(sb.buf[:0], message...)
	hmacSHA256Into(h, sb, key, sb.buf)
	hex.Encode(sb.hexOut[:], sb.sum[:])
	return string(sb.hexOut[:])
}

func hmacSHA256Into(h hash.Hash, sb *cryptoScratch, key, msg []byte) {
	k := key
	if len(k) > sha256.BlockSize {
		h.Reset()
		_, _ = h.Write(k)
		h.Sum(sb.inner[:0])
		k = sb.inner[:]
	}
	for i := 0; i < sha256.BlockSize; i++ {
		var b byte
		if i < len(k) {
			b = k[i]
		}
		sb.ipad[i] = b ^ 0x36
		sb.opad[i] = b ^ 0x5c
	}
	h.Reset()
	_, _ = h.Write(sb.ipad[:])
	_, _ = h.Write(msg)
	h.Sum(sb.inner[:0])

	h.Reset()
	_, _ = h.Write(sb.opad[:])
	_, _ = h.Write(sb.inner[:])
	h.Sum(sb.sum[:0])
}

func verifyKeyRingPooledBytes(h hash.Hash, sb *cryptoScratch, k *KeyRing, msg, sigBytes []byte) bool {
	if len(sigBytes) != sha256.Size*2 {
		return false
	}
	if _, err := hex.Decode(sb.sigDec[:], sigBytes); err != nil {
		return false
	}
	hmacSHA256Into(h, sb, k.primary, msg)
	if subtle.ConstantTimeCompare(sb.sum[:], sb.sigDec[:]) == 1 {
		return true
	}
	for _, prev := range k.previous {
		hmacSHA256Into(h, sb, prev, msg)
		if subtle.ConstantTimeCompare(sb.sum[:], sb.sigDec[:]) == 1 {
			return true
		}
	}
	return false
}

func constantTimeEqualBytesString(a []byte, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := 0; i < len(a); i++ {
		diff |= a[i] ^ b[i]
	}
	return subtle.ConstantTimeByteEq(diff, 0) == 1
}
