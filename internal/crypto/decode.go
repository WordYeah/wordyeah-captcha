package crypto

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
)

// DecodeToken decodes a base64-encoded JSON string, raw JSON string, or map.
func DecodeToken(raw any) (map[string]any, error) {
	switch v := raw.(type) {
	case map[string]any:
		return v, nil
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return nil, errors.New("empty token")
		}
		if strings.HasPrefix(s, "{") {
			return unmarshalMap([]byte(s))
		}
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding,
			base64.RawStdEncoding,
			base64.URLEncoding,
			base64.RawURLEncoding,
		} {
			if b, err := enc.DecodeString(s); err == nil {
				if m, err := unmarshalMap(b); err == nil {
					return m, nil
				}
			}
		}
		return nil, errors.New("invalid base64 json token")
	default:
		return nil, errors.New("unsupported token type")
	}
}

// DetectProvider infers the PoW provider from payload fields or fallback request.
func DetectProvider(requested string, decoded map[string]any) string {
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
	return normalizeProvider(requested)
}

func normalizeProvider(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	switch p {
	case "", "altcha", ProviderAltcha:
		return ProviderAltcha
	case "cap", ProviderCap:
		return ProviderCap
	default:
		return p
	}
}

func parseAltchaSaltMeta(salt string) (int64, string, error) {
	idx := strings.IndexByte(salt, '?')
	if idx < 0 {
		return 0, "", errors.New("salt missing query params")
	}
	q, err := url.ParseQuery(salt[idx+1:])
	if err != nil {
		return 0, "", err
	}
	expStr := strings.TrimSpace(q.Get("expires"))
	if expStr == "" {
		return 0, "", errors.New("salt missing expires")
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil {
		return 0, "", err
	}
	return exp, strings.TrimSpace(q.Get("sitekey")), nil
}

func unmarshalMap(b []byte) (map[string]any, error) {
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("null json object")
	}
	return m, nil
}

func getString(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	s, _ := v.(string)
	return s
}

func getInt64(m map[string]any, key string) (int64, bool) {
	v, ok := m[key]
	if !ok || v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case json.Number:
		val, err := n.Int64()
		return val, err == nil
	case float64:
		if float64(int64(n)) != n {
			return 0, false
		}
		return int64(n), true
	case int64:
		return n, true
	case int:
		return int64(n), true
	case string:
		val, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64)
		return val, err == nil
	default:
		return 0, false
	}
}
