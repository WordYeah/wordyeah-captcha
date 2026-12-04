package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	ProviderAltcha = "altcha-sha256-v1"
	ProviderCap    = "cap-sha256-v1"
)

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
	saltHex, err := randomHex(12)
	if err != nil {
		return nil, err
	}
	salt := fmt.Sprintf("%s?expires=%d&sitekey=%s", saltHex, expiresAt, url.QueryEscape(p.Sitekey))

	nBig, err := rand.Int(rand.Reader, big.NewInt(int64(maxNum)+1))
	if err != nil {
		return nil, fmt.Errorf("random solution: %w", err)
	}
	solution := nBig.Int64()

	challengeHash := sha256Hex(salt + strconv.FormatInt(solution, 10))
	signature := s.keys.SignHex(challengeHash)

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
	msg := capSignMessage(token, salt, diff, expiresAt)
	signature := s.keys.SignHex(msg)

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

	alg := strings.ToUpper(strings.TrimSpace(getString(m, "algorithm")))
	if alg != "" && alg != "SHA-256" {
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
	if !s.keys.VerifyHex(challenge, signature) {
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

	computed := sha256Hex(salt + strconv.FormatInt(number, 10))
	if !ConstantTimeEqual(computed, challenge) {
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
	msg := capSignMessage(token, salt, int(difficulty), expiresAt)
	if !s.keys.VerifyHex(msg, signature) {
		res.Reason = "invalid_signature"
		return res
	}
	if now.Unix() > expiresAt {
		res.Reason = "challenge_expired"
		return res
	}

	digest := sha256Hex(token + ":" + salt + ":" + strconv.FormatInt(nonce, 10))
	prefix := strings.Repeat("0", int(difficulty))
	if !strings.HasPrefix(digest, prefix) {
		res.Reason = "invalid_pow_solution"
		return res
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

func capSignMessage(token, salt string, difficulty int, expiresAt int64) string {
	return token + ":" + salt + ":" + strconv.Itoa(difficulty) + ":" + strconv.FormatInt(expiresAt, 10)
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
