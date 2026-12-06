package privacypass

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	// AuthScheme is the HTTP authentication scheme defined in IETF RFC 9576.
	AuthScheme = "PrivateToken"

	// TokenTypePublicVerifiable aligns with RFC 9578 publicly verifiable tokens (0x0002).
	TokenTypePublicVerifiable uint16 = 0x0002

	// MinBatchCount and MaxBatchCount bound per-issuance token batch sizes.
	MinBatchCount = 1
	MaxBatchCount = 5

	// TTL bounds and default for minted Privacy Pass tokens.
	MinTTL     = 60 * time.Second
	MaxTTL     = 3600 * time.Second
	DefaultTTL = 1800 * time.Second

	// TokenRawSize is the fixed binary wire length of a WordYeah Privacy Pass token:
	// [0:2] token_type | [2:34] nonce | [34:66] context_digest | [66:74] expires_at | [74:106] key_id | [106:170] signature.
	TokenRawSize = 170

	// EncodedTokenLen is the exact unpadded base64url length of TokenRawSize (227 bytes).
	EncodedTokenLen = 227

	// MaxWorkspaceIDLen caps trimmed workspace identifier length in bytes.
	MaxWorkspaceIDLen = 128

	// MaxHeaderLen caps HTTP WWW-Authenticate and Authorization header length to prevent DoS.
	MaxHeaderLen = 4096

	// Redemption outcome reason codes.
	ReasonRedeemed             = "redeemed"
	ReasonInvalidFormat        = "invalid_format"
	ReasonUnsupportedTokenType = "unsupported_token_type"
	ReasonUnknownKey           = "unknown_key"
	ReasonTokenExpired         = "token_expired"
	ReasonWorkspaceMismatch    = "workspace_mismatch"
	ReasonInvalidSignature     = "invalid_signature"
	ReasonTokenReplayed        = "token_replayed"
	ReasonStoreError           = "store_error"

	ctxDomainPrefix = "wordyeah-pp-ctx-v1\x00"
	sigDomainPrefix = "wordyeah-pp-sig-v1\x00"

	memoryStoreShardCount     = 16
	memoryStorePruneThreshold = 1024
)

var (
	ErrNilIssuer          = errors.New("privacypass: nil issuer")
	ErrNilVerifier        = errors.New("privacypass: nil verifier")
	ErrNilNonceStore      = errors.New("privacypass: nil nonce store")
	ErrInvalidPrivateKey  = errors.New("privacypass: invalid ed25519 private key")
	ErrInvalidPublicKey   = errors.New("privacypass: invalid ed25519 public key")
	ErrNoPublicKeys       = errors.New("privacypass: at least one ed25519 public key is required")
	ErrInvalidWorkspaceID = errors.New("privacypass: workspace_id must be 1..128 printable non-control bytes")
	ErrInvalidBatchCount  = errors.New("privacypass: batch count out of allowed range")

	strictRawURLEncoding = base64.RawURLEncoding.Strict()
)

// BuildChallengeHeader formats an RFC 9576 WWW-Authenticate PrivateToken challenge header.
// Returns an empty string if either parameter is empty or contains invalid characters.
func BuildChallengeHeader(challengeB64, tokenKeyB64 string) string {
	c := strings.TrimSpace(challengeB64)
	k := strings.TrimSpace(tokenKeyB64)
	if !isValidB64Param(c) || !isValidB64Param(k) {
		return ""
	}
	return AuthScheme + " challenge=" + c + ", token-key=" + k
}

// ParseChallengeHeader parses an RFC 9576 WWW-Authenticate header value and extracts
// the PrivateToken challenge and token-key parameters. Supports case-insensitive scheme
// and parameter names, optional quotes, multi-scheme headers, and extension auth-params.
func ParseChallengeHeader(headerVal string) (challengeB64, tokenKeyB64 string, ok bool) {
	params, ok := parsePrivateTokenParams(headerVal, true)
	if !ok {
		return "", "", false
	}
	if !params.hasChallenge || !params.hasTokenKey {
		return "", "", false
	}
	if !isValidB64Param(params.challenge) || !isValidB64Param(params.tokenKey) {
		return "", "", false
	}
	return params.challenge, params.tokenKey, true
}

// BuildAuthorizationHeader formats an RFC 9576 Authorization PrivateToken header value.
// Returns an empty string if tokenB64 is empty or contains invalid characters.
func BuildAuthorizationHeader(tokenB64 string) string {
	t := strings.TrimSpace(tokenB64)
	if !isValidB64Param(t) {
		return ""
	}
	return AuthScheme + " token=" + t
}

// ParseAuthorizationHeader extracts the token parameter from an Authorization: PrivateToken
// header value, safely handling multi-scheme headers while rejecting control characters,
// oversized headers, duplicate PrivateToken schemes, and unknown PrivateToken parameters.
func ParseAuthorizationHeader(headerVal string) (tokenB64 string, ok bool) {
	params, ok := parsePrivateTokenParams(headerVal, false)
	if !ok || !params.hasToken {
		return "", false
	}
	if !isValidB64Param(params.token) {
		return "", false
	}
	return params.token, true
}

// Issuer mints workspace-scoped, unlinkable Ed25519 Privacy Pass tokens.
type Issuer struct {
	priv        ed25519.PrivateKey
	pub         ed25519.PublicKey
	keyID       [32]byte
	tokenKeyB64 string
}

// NewIssuer validates priv and constructs a thread-safe Issuer.
func NewIssuer(priv ed25519.PrivateKey) (*Issuer, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	derived := ed25519.NewKeyFromSeed(priv.Seed())
	if subtle.ConstantTimeCompare(derived, priv) != 1 {
		return nil, ErrInvalidPrivateKey
	}
	privCopy := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
	copy(privCopy, priv)

	pubCopy := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(pubCopy, privCopy[32:])

	kid := sha256.Sum256(pubCopy)
	return &Issuer{
		priv:        privCopy,
		pub:         pubCopy,
		keyID:       kid,
		tokenKeyB64: base64.RawURLEncoding.EncodeToString(pubCopy),
	}, nil
}

// PublicKey returns a defensive copy of the issuer's Ed25519 public key.
func (i *Issuer) PublicKey() ed25519.PublicKey {
	if i == nil {
		return nil
	}
	out := make(ed25519.PublicKey, len(i.pub))
	copy(out, i.pub)
	return out
}

// KeyID returns SHA-256(ed25519PublicKey).
func (i *Issuer) KeyID() [32]byte {
	if i == nil {
		return [32]byte{}
	}
	return i.keyID
}

// TokenKeyBase64URL returns the unpadded base64url encoding of the Ed25519 public key.
func (i *Issuer) TokenKeyBase64URL() string {
	if i == nil {
		return ""
	}
	return i.tokenKeyB64
}

// MintBatch issues count (1..5) independent single-use unlinkable tokens bound to workspaceID.
// No IP, User-Agent, Cookie, or plaintext workspace/domain string is embedded in the token.
func (i *Issuer) MintBatch(workspaceID string, count int, ttl time.Duration, now time.Time) ([]string, error) {
	if i == nil || len(i.priv) != ed25519.PrivateKeySize {
		return nil, ErrNilIssuer
	}
	ws, ok := normalizeWorkspaceID(workspaceID)
	if !ok {
		return nil, ErrInvalidWorkspaceID
	}
	if count < MinBatchCount || count > MaxBatchCount {
		return nil, fmt.Errorf("%w: got %d, want [%d, %d]", ErrInvalidBatchCount, count, MinBatchCount, MaxBatchCount)
	}

	if ttl <= 0 {
		ttl = DefaultTTL
	} else if ttl < MinTTL {
		ttl = MinTTL
	} else if ttl > MaxTTL {
		ttl = MaxTTL
	}

	if now.IsZero() {
		now = time.Now().UTC()
	}
	expiresAt := now.Add(ttl).Unix()
	ctxDigest := computeContextDigest(ws, i.keyID)

	var raw [TokenRawSize]byte
	binary.BigEndian.PutUint16(raw[0:2], TokenTypePublicVerifiable)
	copy(raw[34:66], ctxDigest[:])
	binary.BigEndian.PutUint64(raw[66:74], uint64(expiresAt))
	copy(raw[74:106], i.keyID[:])

	var sigMsg [len(sigDomainPrefix) + 106]byte
	copy(sigMsg[0:len(sigDomainPrefix)], sigDomainPrefix)

	var encBuf [EncodedTokenLen]byte
	tokens := make([]string, count)
	for idx := 0; idx < count; idx++ {
		if _, err := rand.Read(raw[2:34]); err != nil {
			return nil, fmt.Errorf("privacypass: csprng read failed: %w", err)
		}
		copy(sigMsg[len(sigDomainPrefix):], raw[0:106])
		sig := ed25519.Sign(i.priv, sigMsg[:])
		copy(raw[106:170], sig)

		base64.RawURLEncoding.Encode(encBuf[:], raw[:])
		tokens[idx] = string(encBuf[:])
	}
	return tokens, nil
}

// NonceStore provides atomic single-use nonce consumption with TTL retention.
type NonceStore interface {
	ConsumeOnce(ctx context.Context, key string, ttl time.Duration) (bool, error)
}

// Consumer matches internal/store.ReplayStore's Consume method signature for zero-import adaptation.
type Consumer interface {
	Consume(ctx context.Context, key string, ttl time.Duration) (bool, error)
}

type consumerAdapter struct {
	c Consumer
}

func (a consumerAdapter) ConsumeOnce(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	return a.c.Consume(ctx, key, ttl)
}

// AdaptConsumer wraps any store implementing Consume(ctx, key, ttl) (such as internal/store.ReplayStore)
// as a NonceStore without introducing package coupling.
func AdaptConsumer(c Consumer) NonceStore {
	if c == nil {
		return nil
	}
	return consumerAdapter{c: c}
}

// RedeemResult describes the outcome of attempting to verify and consume a Privacy Pass token.
type RedeemResult struct {
	Valid     bool
	Reason    string
	KeyID     string
	NonceHash string
	ExpiresAt int64
}

type verifierKey struct {
	pub      ed25519.PublicKey
	keyIDHex string
}

// Verifier validates and redeems Privacy Pass tokens across one or more trusted Ed25519 public keys.
type Verifier struct {
	keys map[[32]byte]verifierKey
}

// NewVerifier builds an immutable multi-key Verifier indexed by 32-byte SHA-256(publicKey).
func NewVerifier(pubKeys ...ed25519.PublicKey) (*Verifier, error) {
	if len(pubKeys) == 0 {
		return nil, ErrNoPublicKeys
	}
	keyMap := make(map[[32]byte]verifierKey, len(pubKeys))
	for _, pk := range pubKeys {
		if len(pk) != ed25519.PublicKeySize {
			return nil, ErrInvalidPublicKey
		}
		pubCopy := make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(pubCopy, pk)
		kid := sha256.Sum256(pubCopy)
		keyMap[kid] = verifierKey{
			pub:      pubCopy,
			keyIDHex: hex.EncodeToString(kid[:]),
		}
	}
	return &Verifier{keys: keyMap}, nil
}

// Redeem verifies and atomically consumes a bare base64url token or Authorization: PrivateToken header.
// Verification strictly precedes replay-store mutation so malformed, expired, cross-workspace,
// or forged tokens can never pre-burn valid nonces or amplify replay-store writes.
func (v *Verifier) Redeem(
	ctx context.Context,
	rawTokenOrAuthHeader string,
	expectedWorkspaceID string,
	store NonceStore,
	now time.Time,
) (RedeemResult, error) {
	if v == nil {
		return RedeemResult{Valid: false, Reason: ReasonUnknownKey}, ErrNilVerifier
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// Step 1: Length & binary decode validation -> invalid_format.
	tokenB64, ok := extractRawTokenB64(rawTokenOrAuthHeader)
	if !ok || len(tokenB64) != EncodedTokenLen {
		return RedeemResult{Valid: false, Reason: ReasonInvalidFormat}, nil
	}

	var raw [TokenRawSize]byte
	n, err := strictRawURLEncoding.Decode(raw[:], []byte(tokenB64))
	if err != nil || n != TokenRawSize {
		return RedeemResult{Valid: false, Reason: ReasonInvalidFormat}, nil
	}

	// Step 2: token_type validation -> unsupported_token_type.
	tokType := binary.BigEndian.Uint16(raw[0:2])
	if tokType != TokenTypePublicVerifiable {
		return RedeemResult{Valid: false, Reason: ReasonUnsupportedTokenType}, nil
	}

	// Step 3: key_id lookup -> unknown_key.
	var kid [32]byte
	copy(kid[:], raw[74:106])
	vk, exists := v.keys[kid]
	if !exists {
		return RedeemResult{
			Valid:  false,
			Reason: ReasonUnknownKey,
			KeyID:  hex.EncodeToString(kid[:]),
		}, nil
	}

	// Step 4: expires_at validation (now.Unix() > expiresAt) -> token_expired (never touches store).
	expiresAt := int64(binary.BigEndian.Uint64(raw[66:74]))
	if expiresAt <= 0 || now.Unix() > expiresAt {
		return RedeemResult{
			Valid:     false,
			Reason:    ReasonTokenExpired,
			KeyID:     vk.keyIDHex,
			ExpiresAt: expiresAt,
		}, nil
	}

	// Step 5: Constant-time context_digest comparison against expectedWorkspaceID -> workspace_mismatch.
	ws, wsOK := normalizeWorkspaceID(expectedWorkspaceID)
	if !wsOK {
		return RedeemResult{
			Valid:     false,
			Reason:    ReasonWorkspaceMismatch,
			KeyID:     vk.keyIDHex,
			ExpiresAt: expiresAt,
		}, nil
	}
	expectedDigest := computeContextDigest(ws, kid)
	if subtle.ConstantTimeCompare(raw[34:66], expectedDigest[:]) != 1 {
		return RedeemResult{
			Valid:     false,
			Reason:    ReasonWorkspaceMismatch,
			KeyID:     vk.keyIDHex,
			ExpiresAt: expiresAt,
		}, nil
	}

	// Step 6: Ed25519 signature verification -> invalid_signature.
	var sigMsg [len(sigDomainPrefix) + 106]byte
	copy(sigMsg[0:len(sigDomainPrefix)], sigDomainPrefix)
	copy(sigMsg[len(sigDomainPrefix):], raw[0:106])
	if !ed25519.Verify(vk.pub, sigMsg[:], raw[106:170]) {
		return RedeemResult{
			Valid:     false,
			Reason:    ReasonInvalidSignature,
			KeyID:     vk.keyIDHex,
			ExpiresAt: expiresAt,
		}, nil
	}

	// Compute NonceHash (SHA-256(nonce)) and replay key ("pp:" + hex(nonce)) only after cryptographic authentication.
	nonceSum := sha256.Sum256(raw[2:34])
	var nonceHashHex [64]byte
	hex.Encode(nonceHashHex[:], nonceSum[:])
	nonceHash := string(nonceHashHex[:])

	if store == nil {
		return RedeemResult{
			Valid:     false,
			Reason:    ReasonStoreError,
			KeyID:     vk.keyIDHex,
			NonceHash: nonceHash,
			ExpiresAt: expiresAt,
		}, ErrNilNonceStore
	}

	// Step 7: Atomic single-use nonce consumption with remainingTTL >= 1s.
	remainingTTL := time.Unix(expiresAt, 0).Sub(now)
	if remainingTTL < time.Second {
		remainingTTL = time.Second
	}

	var replayKeyBuf [3 + 64]byte
	replayKeyBuf[0] = 'p'
	replayKeyBuf[1] = 'p'
	replayKeyBuf[2] = ':'
	hex.Encode(replayKeyBuf[3:], raw[2:34])

	consumed, err := store.ConsumeOnce(ctx, string(replayKeyBuf[:]), remainingTTL)
	if err != nil {
		return RedeemResult{
			Valid:     false,
			Reason:    ReasonStoreError,
			KeyID:     vk.keyIDHex,
			NonceHash: nonceHash,
			ExpiresAt: expiresAt,
		}, err
	}
	if !consumed {
		return RedeemResult{
			Valid:     false,
			Reason:    ReasonTokenReplayed,
			KeyID:     vk.keyIDHex,
			NonceHash: nonceHash,
			ExpiresAt: expiresAt,
		}, nil
	}

	return RedeemResult{
		Valid:     true,
		Reason:    ReasonRedeemed,
		KeyID:     vk.keyIDHex,
		NonceHash: nonceHash,
		ExpiresAt: expiresAt,
	}, nil
}

type nonceShard struct {
	mu      sync.Mutex
	entries map[string]time.Time
}

// MemoryNonceStore is a sharded, lock-contention-minimized in-memory NonceStore
// suitable for unit tests, benchmarks, and single-node deployments.
type MemoryNonceStore struct {
	shards  [memoryStoreShardCount]nonceShard
	nowFunc func() time.Time
}

// NewMemoryNonceStore creates a thread-safe in-memory NonceStore using UTC wall clock time.
func NewMemoryNonceStore() *MemoryNonceStore {
	return NewMemoryNonceStoreWithClock(func() time.Time { return time.Now().UTC() })
}

// NewMemoryNonceStoreWithClock creates a thread-safe in-memory NonceStore with an injectable clock.
func NewMemoryNonceStoreWithClock(nowFunc func() time.Time) *MemoryNonceStore {
	if nowFunc == nil {
		nowFunc = func() time.Time { return time.Now().UTC() }
	}
	m := &MemoryNonceStore{nowFunc: nowFunc}
	for i := range m.shards {
		m.shards[i].entries = make(map[string]time.Time, 64)
	}
	return m
}

// ConsumeOnce atomically marks key as consumed for ttl. Returns (true, nil) on first use
// and (false, nil) if key is already active.
func (m *MemoryNonceStore) ConsumeOnce(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return false, err
		}
	}
	if key == "" {
		return false, errors.New("privacypass: empty replay key")
	}
	if ttl <= 0 {
		ttl = time.Second
	}

	now := m.nowFunc()
	shard := &m.shards[fnv1aShard(key)]

	shard.mu.Lock()
	defer shard.mu.Unlock()

	if exp, exists := shard.entries[key]; exists && now.Before(exp) {
		return false, nil
	}
	if len(shard.entries) >= memoryStorePruneThreshold {
		for k, exp := range shard.entries {
			if !now.Before(exp) {
				delete(shard.entries, k)
			}
		}
	}
	shard.entries[key] = now.Add(ttl)
	return true, nil
}

func fnv1aShard(s string) uint32 {
	var h uint32 = 2166136261
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619
	}
	return h & (memoryStoreShardCount - 1)
}

func normalizeWorkspaceID(workspaceID string) (string, bool) {
	ws := strings.TrimSpace(workspaceID)
	if len(ws) < 1 || len(ws) > MaxWorkspaceIDLen {
		return "", false
	}
	for i := 0; i < len(ws); i++ {
		b := ws[i]
		if b < 0x20 || b == 0x7f {
			return "", false
		}
	}
	return ws, true
}

func computeContextDigest(workspaceID string, keyID [32]byte) [32]byte {
	var buf [len(ctxDomainPrefix) + MaxWorkspaceIDLen + 1 + 32]byte
	n := copy(buf[:], ctxDomainPrefix)
	n += copy(buf[n:], workspaceID)
	buf[n] = 0x00
	n++
	n += copy(buf[n:], keyID[:])
	return sha256.Sum256(buf[:n])
}

func extractRawTokenB64(rawOrHeader string) (string, bool) {
	if len(rawOrHeader) == 0 || len(rawOrHeader) > MaxHeaderLen {
		return "", false
	}
	if hasInvalidHeaderByte(rawOrHeader) {
		return "", false
	}
	s := trimOWS(rawOrHeader)
	if s == "" {
		return "", false
	}
	if hasAuthSyntaxDelimiter(s) || strings.EqualFold(s, AuthScheme) {
		return ParseAuthorizationHeader(s)
	}
	return s, true
}

func hasAuthSyntaxDelimiter(s string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '=', ',', '"', ';':
			return true
		}
	}
	return false
}

type parsedPrivateTokenParams struct {
	challenge    string
	tokenKey     string
	token        string
	hasChallenge bool
	hasTokenKey  bool
	hasToken     bool
}

func parsePrivateTokenParams(headerVal string, isChallenge bool) (parsedPrivateTokenParams, bool) {
	var out parsedPrivateTokenParams
	if len(headerVal) == 0 || len(headerVal) > MaxHeaderLen {
		return out, false
	}
	if hasInvalidHeaderByte(headerVal) {
		return out, false
	}

	s := headerVal
	n := len(s)
	pos := skipOWS(s, 0)
	if pos >= n {
		return out, false
	}

	currentScheme, nextPos := readTCharToken(s, pos)
	if currentScheme == "" {
		return out, false
	}
	pos = nextPos

	foundTarget := false
	for currentScheme != "" {
		if strings.EqualFold(currentScheme, AuthScheme) {
			if foundTarget {
				// Reject duplicate PrivateToken schemes to prevent HTTP auth smuggling.
				return parsedPrivateTokenParams{}, false
			}
			foundTarget = true

			if pos >= n || (s[pos] != ' ' && s[pos] != '\t') {
				return parsedPrivateTokenParams{}, false
			}
			pos = skipOWS(s, pos)
			if pos >= n {
				return parsedPrivateTokenParams{}, false
			}

			paramCount := 0
			currentScheme = ""
			for pos < n {
				tok, tokEnd := readTCharToken(s, pos)
				if tok == "" {
					return parsedPrivateTokenParams{}, false
				}
				eqPos := skipOWS(s, tokEnd)
				if eqPos >= n || s[eqPos] != '=' {
					if paramCount == 0 {
						return parsedPrivateTokenParams{}, false
					}
					if tokEnd < n && s[tokEnd] != ' ' && s[tokEnd] != '\t' && s[tokEnd] != ',' {
						return parsedPrivateTokenParams{}, false
					}
					currentScheme = tok
					pos = tokEnd
					break
				}

				valPos := skipOWS(s, eqPos+1)
				if valPos >= n {
					return parsedPrivateTokenParams{}, false
				}
				var val string
				var valEnd int
				var valOK bool
				if s[valPos] == '"' {
					val, valEnd, valOK = readQuotedString(s, valPos)
				} else {
					val, valEnd, valOK = readUnquotedParamValue(s, valPos)
				}
				if !valOK {
					return parsedPrivateTokenParams{}, false
				}

				paramCount++
				switch {
				case isChallenge && strings.EqualFold(tok, "challenge"):
					if out.hasChallenge {
						return parsedPrivateTokenParams{}, false
					}
					out.challenge = val
					out.hasChallenge = true
				case isChallenge && strings.EqualFold(tok, "token-key"):
					if out.hasTokenKey {
						return parsedPrivateTokenParams{}, false
					}
					out.tokenKey = val
					out.hasTokenKey = true
				case !isChallenge && strings.EqualFold(tok, "token"):
					if out.hasToken {
						return parsedPrivateTokenParams{}, false
					}
					out.token = val
					out.hasToken = true
				case !isChallenge:
					// RFC 9576 Section 2.1.1 Authorization PrivateToken permits only the token parameter.
					return parsedPrivateTokenParams{}, false
				}

				pos = skipOWS(s, valEnd)
				if pos >= n {
					break
				}
				if s[pos] != ',' {
					return parsedPrivateTokenParams{}, false
				}
				pos = skipOWS(s, pos+1)
				if pos >= n {
					return parsedPrivateTokenParams{}, false
				}
			}
			continue
		}

		// Non-PrivateToken scheme: skip bare scheme, token68, or auth-params until next scheme.
		pos = skipOWS(s, pos)
		if pos >= n {
			break
		}
		if s[pos] == ',' {
			pos = skipOWS(s, pos+1)
			if pos >= n {
				return parsedPrivateTokenParams{}, false
			}
			nextScheme, endPos := readTCharToken(s, pos)
			if nextScheme == "" {
				return parsedPrivateTokenParams{}, false
			}
			currentScheme = nextScheme
			pos = endPos
			continue
		}

		nextScheme := ""
		for pos < n {
			commaPos, ok := scanUntilUnquotedComma(s, pos)
			if !ok {
				return parsedPrivateTokenParams{}, false
			}
			if commaPos >= n {
				pos = n
				break
			}
			afterComma := skipOWS(s, commaPos+1)
			if afterComma >= n {
				return parsedPrivateTokenParams{}, false
			}
			cand, candEnd := readTCharToken(s, afterComma)
			if cand == "" {
				return parsedPrivateTokenParams{}, false
			}
			afterCand := skipOWS(s, candEnd)
			if afterCand < n && s[afterCand] == '=' {
				pos = afterComma
				continue
			}
			nextScheme = cand
			pos = candEnd
			break
		}
		currentScheme = nextScheme
	}

	if !foundTarget {
		return parsedPrivateTokenParams{}, false
	}
	return out, true
}

func hasInvalidHeaderByte(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if (b < 0x20 && b != '\t') || b >= 0x7f {
			return true
		}
	}
	return false
}

func trimOWS(s string) string {
	start := 0
	for start < len(s) && (s[start] == ' ' || s[start] == '\t') {
		start++
	}
	end := len(s)
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t') {
		end--
	}
	return s[start:end]
}

func skipOWS(s string, pos int) int {
	for pos < len(s) && (s[pos] == ' ' || s[pos] == '\t') {
		pos++
	}
	return pos
}

func readTCharToken(s string, pos int) (string, int) {
	start := pos
	for pos < len(s) && isTChar(s[pos]) {
		pos++
	}
	return s[start:pos], pos
}

func readUnquotedParamValue(s string, pos int) (string, int, bool) {
	start := pos
	for pos < len(s) {
		b := s[pos]
		if b == ' ' || b == '\t' || b == ',' {
			break
		}
		if !isTChar(b) && b != '/' && b != '=' {
			return "", pos, false
		}
		pos++
	}
	if pos == start {
		return "", pos, false
	}
	return s[start:pos], pos, true
}

func readQuotedString(s string, pos int) (string, int, bool) {
	if pos >= len(s) || s[pos] != '"' {
		return "", pos, false
	}
	pos++
	start := pos
	var bld strings.Builder
	hasEscape := false

	for pos < len(s) {
		b := s[pos]
		if b == '"' {
			if hasEscape {
				return bld.String(), pos + 1, true
			}
			return s[start:pos], pos + 1, true
		}
		if b == '\\' {
			if !hasEscape {
				hasEscape = true
				bld.WriteString(s[start:pos])
			}
			pos++
			if pos >= len(s) {
				return "", pos, false
			}
			esc := s[pos]
			if (esc < 0x20 && esc != '\t') || esc >= 0x7f {
				return "", pos, false
			}
			bld.WriteByte(esc)
			pos++
			continue
		}
		if hasEscape {
			bld.WriteByte(b)
		}
		pos++
	}
	return "", pos, false
}

func scanUntilUnquotedComma(s string, pos int) (int, bool) {
	inQuotes := false
	for pos < len(s) {
		b := s[pos]
		if inQuotes {
			if b == '\\' {
				pos += 2
				if pos > len(s) {
					return pos, false
				}
				continue
			}
			if b == '"' {
				inQuotes = false
			}
			pos++
			continue
		}
		if b == '"' {
			inQuotes = true
			pos++
			continue
		}
		if b == ',' {
			return pos, true
		}
		pos++
	}
	if inQuotes {
		return pos, false
	}
	return pos, true
}

func isTChar(b byte) bool {
	if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
		return true
	}
	switch b {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	default:
		return false
	}
}

func isValidB64Param(s string) bool {
	if len(s) == 0 || len(s) > MaxHeaderLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		isAlphaNum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
		if !isAlphaNum && b != '-' && b != '_' && b != '+' && b != '/' && b != '=' {
			return false
		}
	}
	return true
}
