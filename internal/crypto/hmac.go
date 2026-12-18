package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strings"
)

// KeyRing manages the primary HMAC-SHA256 signing key and optional previous
// keys for seamless zero-downtime key rotation.
type KeyRing struct {
	primary   []byte
	previous  [][]byte
	ephemeral bool
}

// NewKeyRing creates a KeyRing from primary and previous secret strings.
// If primarySecret is empty, a random 32-byte ephemeral key is generated.
func NewKeyRing(primarySecret string, previousSecrets []string) (*KeyRing, error) {
	kr := &KeyRing{}
	primarySecret = strings.TrimSpace(primarySecret)
	if primarySecret == "" {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return nil, fmt.Errorf("generate ephemeral hmac key: %w", err)
		}
		kr.primary = buf
		kr.ephemeral = true
	} else {
		kr.primary = []byte(primarySecret)
	}

	for _, prev := range previousSecrets {
		prev = strings.TrimSpace(prev)
		if prev == "" {
			continue
		}
		kr.previous = append(kr.previous, []byte(prev))
	}
	return kr, nil
}

// IsEphemeral reports whether an auto-generated ephemeral key is in use.
func (k *KeyRing) IsEphemeral() bool {
	return k.ephemeral
}

// SignHex computes HMAC-SHA256(primary, message) and returns lowercase hex.
func (k *KeyRing) SignHex(message string) string {
	return computeHMACHex(k.primary, message)
}

// VerifyHex checks signatureHex against the primary key and all previous keys
// using constant-time comparison.
func (k *KeyRing) VerifyHex(message, signatureHex string) bool {
	sigBytes, err := hex.DecodeString(strings.TrimSpace(signatureHex))
	if err != nil || len(sigBytes) != sha256.Size {
		return false
	}

	if verifyRawHMAC(k.primary, message, sigBytes) {
		return true
	}
	for _, prev := range k.previous {
		if verifyRawHMAC(prev, message, sigBytes) {
			return true
		}
	}
	return false
}

func computeHMACHex(key []byte, message string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(message))
	return hex.EncodeToString(mac.Sum(nil))
}

func verifyRawHMAC(key []byte, message string, expected []byte) bool {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(message))
	actual := mac.Sum(nil)
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

// ConstantTimeEqual compares two strings in constant time.
func ConstantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// DeriveKeys derives domain-separated 32-byte subkeys from primary and previous keyring secrets.
func (k *KeyRing) DeriveKeys(domain string) [][]byte {
	out := make([][]byte, 0, 1+len(k.previous))
	derive := func(raw []byte) []byte {
		mac := hmac.New(sha256.New, raw)
		mac.Write([]byte(domain))
		return mac.Sum(nil)
	}
	if len(k.primary) > 0 {
		out = append(out, derive(k.primary))
	}
	for _, prev := range k.previous {
		if len(prev) > 0 {
			out = append(out, derive(prev))
		}
	}
	return out
}
