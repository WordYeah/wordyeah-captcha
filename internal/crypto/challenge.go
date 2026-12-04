package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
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
)

var sha256Pool = sync.Pool{New: func() any { return sha256.New() }}

type cryptoScratch struct {
	buf                []byte
	sum, inner, sigDec [sha256.Size]byte
	hexOut             [sha256.Size * 2]byte
	ipad, opad         [sha256.BlockSize]byte
	rand8              [8]byte
}

var scratchPool = sync.Pool{New: func() any { return &cryptoScratch{buf: make([]byte, 0, 256)} }}

func getScratch() *cryptoScratch {
	sb := scratchPool.Get().(*cryptoScratch)
	sb.buf = sb.buf[:0]
	return sb
}

func putScratch(sb *cryptoScratch) {
	if cap(sb.buf) > 4096 {
		sb.buf = make([]byte, 0, 256)
	} else {
		sb.buf = sb.buf[:0]
	}
	scratchPool.Put(sb)
}

// IssueParams configures a single challenge issuance.
type IssueParams struct {
	Provider   string
	Sitekey    string
	MaxNumber  int
	Difficulty int
	TTLSeconds int
	Now        time.Time
}

// IssuedChallenge represents an issued PoW challenge.
type IssuedChallenge struct {
	ChallengeID string         `json:"challenge_id"`
	Provider    string         `json:"provider"`
	ExpiresAt   int64          `json:"expires_at"`
	Challenge   map[string]any `json:"challenge"`
}

// VerifyResult captures the outcome of cryptographic + PoW verification.
type VerifyResult struct {
	Valid       bool
	Reason      string
	ChallengeID string
	Provider    string
	ReplayKey   string
	ExpiresAt   int64
	SolveMs     int64
}

// Service issues and verifies ALTCHA and Cap.js PoW challenges.
type Service struct {
	keys *KeyRing
}

// NewService constructs a challenge Service backed by KeyRing.
func NewService(keys *KeyRing) *Service {
	return &Service{keys: keys}
}

// Issue creates a signed ALTCHA or Cap.js challenge.
func (s *Service) Issue(p IssueParams) (*IssuedChallenge, error) {
	now := p.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if p.TTLSeconds <= 0 {
		p.TTLSeconds = 300
	}
	expiresAt := now.Add(time.Duration(p.TTLSeconds) * time.Second).Unix()

	provider := strings.ToLower(strings.TrimSpace(p.Provider))
	if provider == "" {
		provider = ProviderAltcha
	}

	switch provider {
	case ProviderAltcha:
		return s.issueAltcha(p, expiresAt)
	case ProviderCap:
		return s.issueCap(p, expiresAt)
	default:
		return nil, fmt.Errorf("unsupported provider: %s", provider)
	}
}

func (s *Service) issueAltcha(p IssueParams, expiresAt int64) (*IssuedChallenge, error) {
	maxNum := p.MaxNumber
	if maxNum <= 0 {
		maxNum = 50000
	}

	sb := getScratch()
	defer putScratch(sb)

	// Build salt: "<24-char-hex>?expires=<unix>&sitekey=<escaped>"
	if _, err := rand.Read(sb.sum[:12]); err != nil {
		return nil, err
	}
	hex.Encode(sb.hexOut[:24], sb.sum[:12])
	sb.buf = append(sb.buf[:0], sb.hexOut[:24]...)
	sb.buf = append(sb.buf, "?expires="...)
	sb.buf = strconv.AppendInt(sb.buf, expiresAt, 10)
	sb.buf = append(sb.buf, "&sitekey="...)
	sb.buf = append(sb.buf, url.QueryEscape(p.Sitekey)...)
	salt := string(sb.buf)

	solution, err := randomInt64(sb, int64(maxNum))
	if err != nil {
		return nil, fmt.Errorf("random solution: %w", err)
	}

	// Compute SHA-256(salt + strconv.FormatInt(solution, 10)) in place.
	sb.buf = strconv.AppendInt(sb.buf, solution, 10)
	h := sha256Pool.Get().(hash.Hash)
	defer sha256Pool.Put(h)

	h.Reset()
	_, _ = h.Write(sb.buf)
	h.Sum(sb.sum[:0])
	hex.Encode(sb.hexOut[:], sb.sum[:])
	challengeHash := string(sb.hexOut[:])

	// Sign challengeHash using pooled HMAC-SHA256.
	hmacSHA256Into(h, sb, s.keys.primary, sb.hexOut[:])
	hex.Encode(sb.hexOut[:], sb.sum[:])
	signature := string(sb.hexOut[:])

	return &IssuedChallenge{
		ChallengeID: challengeHash,
		Provider:    ProviderAltcha,
		ExpiresAt:   expiresAt,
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
	token, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	salt, err := randomHex(12)
	if err != nil {
		return nil, err
	}

	sb := getScratch()
	defer putScratch(sb)
	h := sha256Pool.Get().(hash.Hash)
	defer sha256Pool.Put(h)

	sb.buf = appendCapSignMessage(sb.buf[:0], token, salt, diff, expiresAt)
	hmacSHA256Into(h, sb, s.keys.primary, sb.buf)
	hex.Encode(sb.hexOut[:], sb.sum[:])
	signature := string(sb.hexOut[:])

	return &IssuedChallenge{
		ChallengeID: token,
		Provider:    ProviderCap,
		ExpiresAt:   expiresAt,
		Challenge: map[string]any{
			"token":      token,
			"salt":       salt,
			"difficulty": diff,
			"expires_at": expiresAt,
			"signature":  signature,
		},
	}, nil
}

// VerifyPayload decodes rawToken (base64 JSON or raw JSON object) and verifies
// signature, expiration, and PoW solution without touching replay storage.
func (s *Service) VerifyPayload(rawToken any, requestedProvider string, expectedSitekey string, now time.Time) VerifyResult {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	decoded, err := DecodeToken(rawToken)
	if err != nil {
		return VerifyResult{Valid: false, Reason: "malformed_payload", Provider: normalizeProvider(requestedProvider)}
	}
	provider := DetectProvider(requestedProvider, decoded)
	switch provider {
	case ProviderAltcha:
		return s.verifyAltcha(decoded, expectedSitekey, now)
	case ProviderCap:
		return s.verifyCap(decoded, now)
	default:
		return VerifyResult{Valid: false, Reason: "unsupported_provider", Provider: provider}
	}
}

func (s *Service) verifyAltcha(m map[string]any, expectedSitekey string, now time.Time) VerifyResult {
	res := VerifyResult{Provider: ProviderAltcha}

	alg := strings.TrimSpace(getString(m, "algorithm"))
	if alg != "" && !strings.EqualFold(alg, "SHA-256") {
		res.Reason = "invalid_parameters"
		return res
	}
	challenge := strings.TrimSpace(getString(m, "challenge"))
	salt := strings.TrimSpace(getString(m, "salt"))
	signature := strings.TrimSpace(getString(m, "signature"))
	number, okNum := getInt64(m, "number")
	if challenge == "" || salt == "" || signature == "" || !okNum {
		res.Reason = "missing_fields"
		return res
	}
	res.ChallengeID = challenge

	if number < 0 {
		res.Reason = "invalid_number"
		return res
	}

	sb := getScratch()
	defer putScratch(sb)
	h := sha256Pool.Get().(hash.Hash)
	defer sha256Pool.Put(h)

	sb.buf = append(sb.buf[:0], challenge...)
	if !verifyKeyRingPooled(h, sb, s.keys, sb.buf, signature) {
		res.Reason = "invalid_signature"
		return res
	}

	expiresAt, skInSalt, err := parseAltchaSaltMeta(salt)
	if err != nil {
		res.Reason = "invalid_parameters"
		return res
	}
	if expectedSitekey != "" && skInSalt != "" && skInSalt != expectedSitekey {
		res.Reason = "invalid_parameters"
		return res
	}
	if now.Unix() > expiresAt {
		res.Reason = "challenge_expired"
		return res
	}

	sb.buf = append(sb.buf[:0], salt...)
	sb.buf = strconv.AppendInt(sb.buf, number, 10)
	h.Reset()
	_, _ = h.Write(sb.buf)
	h.Sum(sb.sum[:0])
	hex.Encode(sb.hexOut[:], sb.sum[:])

	if !constantTimeEqualBytesString(sb.hexOut[:], challenge) {
		res.Reason = "invalid_solution"
		return res
	}

	res.Valid = true
	res.Reason = "verified"
	res.ExpiresAt = expiresAt
	res.SolveMs = extractPayloadSolveMs(m)
	res.ReplayKey = "altcha:" + challenge + ":" + signature
	return res
}

func (s *Service) verifyCap(m map[string]any, now time.Time) VerifyResult {
	res := VerifyResult{Provider: ProviderCap}

	token := strings.TrimSpace(getString(m, "token"))
	salt := strings.TrimSpace(getString(m, "salt"))
	signature := strings.TrimSpace(getString(m, "signature"))
	difficulty, okDiff := getInt64(m, "difficulty")
	expiresAt, okExp := getInt64(m, "expires_at")
	nonce, okNonce := getInt64(m, "nonce")
	if token == "" || salt == "" || signature == "" || !okDiff || !okExp || !okNonce {
		res.Reason = "missing_fields"
		return res
	}
	res.ChallengeID = token

	if difficulty < 1 || difficulty > 8 || nonce < 0 {
		res.Reason = "invalid_parameters"
		return res
	}

	sb := getScratch()
	defer putScratch(sb)
	h := sha256Pool.Get().(hash.Hash)
	defer sha256Pool.Put(h)

	sb.buf = appendCapSignMessage(sb.buf[:0], token, salt, int(difficulty), expiresAt)
	if !verifyKeyRingPooled(h, sb, s.keys, sb.buf, signature) {
		res.Reason = "invalid_signature"
		return res
	}
	if now.Unix() > expiresAt {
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
			res.Reason = "invalid_pow_solution"
			return res
		}
	}

	res.Valid = true
	res.Reason = "verified"
	res.ExpiresAt = expiresAt
	res.SolveMs = extractPayloadSolveMs(m)
	res.ReplayKey = "cap:" + token + ":" + signature
	return res
}

func extractPayloadSolveMs(m map[string]any) int64 {
	for _, key := range []string{"took", "solve_ms", "elapsed_ms"} {
		if v, ok := getInt64(m, key); ok && v > 0 {
			return v
		}
	}
	return 0
}

func appendCapSignMessage(dst []byte, token, salt string, difficulty int, expiresAt int64) []byte {
	dst = append(dst, token...)
	dst = append(dst, ':')
	dst = append(dst, salt...)
	dst = append(dst, ':')
	dst = strconv.AppendInt(dst, int64(difficulty), 10)
	dst = append(dst, ':')
	return strconv.AppendInt(dst, expiresAt, 10)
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

func verifyKeyRingPooled(h hash.Hash, sb *cryptoScratch, k *KeyRing, msg []byte, signatureHex string) bool {
	sig := strings.TrimSpace(signatureHex)
	if len(sig) != sha256.Size*2 {
		return false
	}
	copy(sb.hexOut[:], sig)
	if _, err := hex.Decode(sb.sigDec[:], sb.hexOut[:]); err != nil {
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
