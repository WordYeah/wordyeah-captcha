package server

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"github.com/wordyeah/wordyeah-captcha/internal/adaptive"
	"github.com/wordyeah/wordyeah-captcha/internal/agentpass"
	"github.com/wordyeah/wordyeah-captcha/internal/config"
	"github.com/wordyeah/wordyeah-captcha/internal/privacypass"
	"github.com/wordyeah/wordyeah-captcha/internal/store"
)

var (
	errPrivacyPassInvalid   = []string{"invalid-privacy-pass"}
	errPrivacyPassExpired   = []string{"privacy-pass-expired"}
	errPrivacyPassReplayed  = []string{"privacy-pass-replayed"}
	errPrivacyPassWorkspace = []string{"privacy-pass-workspace-mismatch"}
)

var privacyPassReasonToCodes = map[string][]string{
	privacypass.ReasonInvalidFormat:        errPrivacyPassInvalid,
	privacypass.ReasonUnsupportedTokenType: errPrivacyPassInvalid,
	privacypass.ReasonUnknownKey:           errPrivacyPassInvalid,
	privacypass.ReasonInvalidSignature:     errPrivacyPassInvalid,
	privacypass.ReasonTokenExpired:         errPrivacyPassExpired,
	privacypass.ReasonTokenReplayed:        errPrivacyPassReplayed,
	privacypass.ReasonWorkspaceMismatch:    errPrivacyPassWorkspace,
	privacypass.ReasonStoreError:           errInternalError,
}

type replayStoreNonceAdapter struct {
	replay store.ReplayStore
}

func (a replayStoreNonceAdapter) ConsumeOnce(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	if a.replay == nil {
		return false, privacypass.ErrNilNonceStore
	}
	return a.replay.Consume(ctx, key, ttl)
}

func buildPrivacyPassVerifier(keys []agentpass.PublicKeyEntry) *privacypass.Verifier {
	if len(keys) == 0 {
		return nil
	}
	pubs := make([]ed25519.PublicKey, 0, len(keys))
	for _, k := range keys {
		raw := strings.TrimSpace(k.PublicKey)
		if raw == "" {
			continue
		}
		b, err := base64.RawURLEncoding.DecodeString(raw)
		if err != nil {
			b, err = base64.StdEncoding.DecodeString(raw)
		}
		if err != nil || len(b) != ed25519.PublicKeySize {
			continue
		}
		pubs = append(pubs, ed25519.PublicKey(b))
	}
	if len(pubs) == 0 {
		return nil
	}
	v, err := privacypass.NewVerifier(pubs...)
	if err != nil {
		return nil
	}
	return v
}

// SetPrivacyPassVerifier explicitly overrides the active IETF Privacy Pass verifier.
func (s *Server) SetPrivacyPassVerifier(v *privacypass.Verifier) {
	s.ppVerifier.Store(v)
}

func hasPrivateTokenAuthHeader(authHeader string) bool {
	trimmed := strings.TrimSpace(authHeader)
	if len(trimmed) < len(privacypass.AuthScheme)+1 {
		return false
	}
	lower := strings.ToLower(trimmed)
	return strings.HasPrefix(lower, "privatetoken ") || strings.HasPrefix(lower, "privatetoken\t")
}

func (s *Server) handleVerifyPrivacyPass(w http.ResponseWriter, r *http.Request, sk config.SitekeyConfig, authHeader, expectedAction string, now time.Time) {
	v := s.ppVerifier.Load()
	if v == nil {
		s.metrics.IncRejected()
		s.autoPilot.Record(sk.Sitekey, adaptive.OutcomeRejected, 0, now)
		if rec := s.getUsage(); rec != nil {
			rec.RecordRejected(sk.Sitekey, now)
		}
		resp := buildVerifyResponse(false, "privacy_pass_unconfigured", "", "ietf-privacy-pass-v1", sk.PrimaryHostname, now, errPrivacyPassInvalid)
		resp.AuthMethod = "privacy_pass"
		writeJSON(w, http.StatusOK, resp)
		return
	}

	res, err := v.Redeem(r.Context(), authHeader, sk.Sitekey, replayStoreNonceAdapter{replay: s.store}, now)
	if err != nil {
		s.metrics.IncRejected()
		if rec := s.getUsage(); rec != nil {
			rec.RecordRejected(sk.Sitekey, now)
		}
		resp := buildVerifyResponse(false, "store_error", "", "ietf-privacy-pass-v1", sk.PrimaryHostname, now, errInternalError)
		resp.AuthMethod = "privacy_pass"
		writeJSON(w, http.StatusOK, resp)
		return
	}

	if res.Valid {
		s.metrics.IncVerified()
		s.autoPilot.Record(sk.Sitekey, adaptive.OutcomeVerified, 0, now)
		if rec := s.getUsage(); rec != nil {
			rec.RecordVerified(sk.Sitekey, now)
		}
		cid := "pp:" + res.NonceHash
		if len(res.NonceHash) > 16 {
			cid = "pp:" + res.NonceHash[:16]
		}
		resp := buildVerifyResponse(true, "verified", cid, "ietf-privacy-pass-v1", sk.PrimaryHostname, now, nil)
		resp.PrincipalType = "human"
		resp.AuthMethod = "privacy_pass"
		writeJSON(w, http.StatusOK, resp)
		return
	}

	s.metrics.IncRejected()
	s.autoPilot.Record(sk.Sitekey, adaptive.OutcomeRejected, 0, now)
	if rec := s.getUsage(); rec != nil {
		rec.RecordRejected(sk.Sitekey, now)
	}
	codes := privacyPassReasonToCodes[res.Reason]
	if len(codes) == 0 {
		codes = errPrivacyPassInvalid
	}
	resp := buildVerifyResponse(false, res.Reason, "", "ietf-privacy-pass-v1", sk.PrimaryHostname, now, codes)
	resp.AuthMethod = "privacy_pass"
	writeJSON(w, http.StatusOK, resp)
}
