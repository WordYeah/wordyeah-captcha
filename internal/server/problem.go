package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	wycrypto "github.com/wordyeah/wordyeah-captcha/internal/crypto"
)

const (
	ContentTypeProblemJSON    = "application/problem+json"
	HeaderProblemDetailsOptIn = "X-WordYeah-Problem-Details"
	HeaderTraceparent         = "Traceparent"
	problemTypeBaseURI        = "https://wuyan.org/probs/"
)

// ProblemDetail represents an RFC 9457 Problem Details JSON response
// (application/problem+json) with WordYeah machine-negotiation extensions.
type ProblemDetail struct {
	Type                string `json:"type"`
	Title               string `json:"title"`
	Status              int    `json:"status"`
	Detail              string `json:"detail,omitempty"`
	Instance            string `json:"instance,omitempty"`
	Error               string `json:"error,omitempty"`
	Sitekey             string `json:"sitekey,omitempty"`
	IssueURL            string `json:"issue_url,omitempty"`
	RecommendedProvider string `json:"recommended_provider,omitempty"`
	WellKnownAgent      string `json:"well_known_agent,omitempty"`
	RetryAfter          int    `json:"retry_after,omitempty"`
	TraceID             string `json:"trace_id,omitempty"`
}

// wantsProblemJSON reports whether the caller opted into RFC 9457 machine-readable
// error responses via Accept: application/problem+json or X-WordYeah-Problem-Details: 1.
func wantsProblemJSON(r *http.Request) bool {
	if r == nil || len(r.Header) == 0 {
		return false
	}
	if strings.TrimSpace(r.Header.Get(HeaderProblemDetailsOptIn)) == "1" {
		return true
	}
	acceptVals := r.Header["Accept"]
	if len(acceptVals) == 0 {
		acceptVals = r.Header["accept"]
	}
	for _, hdr := range acceptVals {
		for len(hdr) > 0 {
			var part string
			if comma := strings.IndexByte(hdr, ','); comma >= 0 {
				part = hdr[:comma]
				hdr = hdr[comma+1:]
			} else {
				part = hdr
				hdr = ""
			}
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			mediaType := part
			params := ""
			if semi := strings.IndexByte(part, ';'); semi >= 0 {
				mediaType = strings.TrimSpace(part[:semi])
				params = part[semi+1:]
			}
			if !strings.EqualFold(mediaType, ContentTypeProblemJSON) {
				continue
			}
			if !hasZeroQualityParam(params) {
				return true
			}
		}
	}
	return false
}

func hasZeroQualityParam(params string) bool {
	for len(params) > 0 {
		var seg string
		if semi := strings.IndexByte(params, ';'); semi >= 0 {
			seg = params[:semi]
			params = params[semi+1:]
		} else {
			seg = params
			params = ""
		}
		seg = strings.TrimSpace(seg)
		eq := strings.IndexByte(seg, '=')
		if eq <= 0 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(seg[:eq]), "q") {
			if q, err := strconv.ParseFloat(strings.TrimSpace(seg[eq+1:]), 64); err == nil && q <= 0 {
				return true
			}
		}
	}
	return false
}

// parseValidTraceparent validates a W3C Trace Context v00 traceparent header value:
// exact 55-byte format `00-<32 lowercase hex>-<16 lowercase hex>-<2 lowercase hex>`,
// non-zero trace-id, non-zero parent-id, and zero whitespace/CRLF/control characters.
func parseValidTraceparent(v string) (traceparent string, traceID string, ok bool) {
	if len(v) != 55 {
		return "", "", false
	}
	if v[0] != '0' || v[1] != '0' || v[2] != '-' || v[35] != '-' || v[52] != '-' {
		return "", "", false
	}

	traceNonZero := false
	for i := 3; i < 35; i++ {
		c := v[i]
		if !isLowerHexByte(c) {
			return "", "", false
		}
		if c != '0' {
			traceNonZero = true
		}
	}
	if !traceNonZero {
		return "", "", false
	}

	parentNonZero := false
	for i := 36; i < 52; i++ {
		c := v[i]
		if !isLowerHexByte(c) {
			return "", "", false
		}
		if c != '0' {
			parentNonZero = true
		}
	}
	if !parentNonZero {
		return "", "", false
	}

	if !isLowerHexByte(v[53]) || !isLowerHexByte(v[54]) {
		return "", "", false
	}

	return v, v[3:35], true
}

func isLowerHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
}

func extractValidTraceparent(r *http.Request) (string, string, bool) {
	if r == nil || len(r.Header) == 0 {
		return "", "", false
	}
	vals := r.Header["Traceparent"]
	if len(vals) == 0 {
		vals = r.Header["traceparent"]
		if len(vals) == 0 {
			return "", "", false
		}
	}
	if len(vals) != 1 {
		return "", "", false
	}
	return parseValidTraceparent(vals[0])
}

func problemTypeURI(code string) string {
	switch code {
	case "rate_limited", "rate_limit_exceeded":
		return problemTypeBaseURI + "rate-limited"
	case "pow_required", "missing_input_response", "agent_pow_required":
		return problemTypeBaseURI + "pow-required"
	case "origin_required":
		return problemTypeBaseURI + "origin-required"
	case "origin_not_allowed":
		return problemTypeBaseURI + "origin-not-allowed"
	case "origin_blocked":
		return problemTypeBaseURI + "origin-blocked"
	case "sitekey_suspended":
		return problemTypeBaseURI + "sitekey-suspended"
	default:
		slug := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(code)), "_", "-")
		if slug == "" {
			slug = "bad-request"
		}
		return problemTypeBaseURI + slug
	}
}

func problemTitle(code string, status int) string {
	switch code {
	case "pow_required", "missing_input_response", "agent_pow_required":
		return "Proof of Work Required"
	case "rate_limited", "rate_limit_exceeded":
		return "Too Many Requests"
	case "origin_required":
		return "Origin Required"
	case "origin_not_allowed":
		return "Origin Not Allowed"
	case "origin_blocked":
		return "Origin Blocked"
	case "sitekey_suspended":
		return "Sitekey Suspended"
	case "invalid_or_disabled_sitekey":
		return "Invalid or Disabled Sitekey"
	default:
		if t := http.StatusText(status); t != "" {
			return t
		}
		return "Request Error"
	}
}

func newPowRequiredProblem(r *http.Request, sitekey, reason string) ProblemDetail {
	var instance string
	if r != nil && r.URL != nil {
		instance = r.URL.Path
	}
	return ProblemDetail{
		Type:                problemTypeURI("pow_required"),
		Title:               problemTitle("pow_required", http.StatusForbidden),
		Status:              http.StatusForbidden,
		Detail:              reason,
		Instance:            instance,
		Error:               reason,
		Sitekey:             sitekey,
		IssueURL:            "/v1/public/challenge/issue",
		RecommendedProvider: wycrypto.ProviderPowV2,
		WellKnownAgent:      "/.well-known/wordyeah-agent.json",
	}
}

func writeProblemJSON(w http.ResponseWriter, r *http.Request, p ProblemDetail) {
	if p.Status <= 0 {
		p.Status = http.StatusBadRequest
	}
	if p.Type == "" {
		p.Type = problemTypeURI(p.Error)
	}
	if p.Title == "" {
		p.Title = problemTitle(p.Error, p.Status)
	}
	if p.Instance == "" && r != nil && r.URL != nil {
		p.Instance = r.URL.Path
	}
	if p.TraceID == "" {
		if _, traceID, ok := extractValidTraceparent(r); ok {
			p.TraceID = traceID
		}
	}

	buf := getJSONBuf()
	defer putJSONBuf(buf)

	status := p.Status
	if err := json.NewEncoder(buf).Encode(p); err != nil {
		buf.Reset()
		buf.WriteString("{\"type\":\"https://wuyan.org/probs/internal-encoding-error\",\"title\":\"Internal Server Error\",\"status\":500}\n")
		status = http.StatusInternalServerError
	}

	h := w.Header()
	h.Set("Content-Type", ContentTypeProblemJSON)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func writeRequestProblemError(w http.ResponseWriter, r *http.Request, status int, code, sitekey string) {
	writeProblemJSON(w, r, ProblemDetail{
		Type:    problemTypeURI(code),
		Title:   problemTitle(code, status),
		Status:  status,
		Detail:  code,
		Error:   code,
		Sitekey: sitekey,
	})
}

func writeNegotiatedError(w http.ResponseWriter, r *http.Request, status int, detail string) {
	if wantsProblemJSON(r) {
		writeRequestProblemError(w, r, status, detail, "")
		return
	}
	writeJSONError(w, status, detail)
}

func writeNegotiatedSitekeyError(w http.ResponseWriter, r *http.Request, status int, code, sitekey string, isPolicyErr bool) {
	if wantsProblemJSON(r) {
		writeRequestProblemError(w, r, status, code, sitekey)
		return
	}
	if isPolicyErr {
		writePolicyJSONError(w, status, code)
		return
	}
	writeJSONError(w, status, code)
}
