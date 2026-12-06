package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"hash"
	"strconv"
	"time"
)

const (
	powV2DefaultMaxNumber = 50000
	powV2HighWorkCutoff   = 160000
	powV2BaseCount        = 4
	powV2HighCount        = 8
	powV2MaxAllowedCount  = 16
	powV2MaxAllowedSubMax = 10_000_000
)

type powV2VerifyWire struct {
	Algorithm  string      `json:"algorithm"`
	Provider   string      `json:"provider"`
	Version    flexInt64   `json:"version"`
	Salt       string      `json:"salt"`
	Count      flexInt64   `json:"count"`
	SubMax     flexInt64   `json:"submax"`
	Challenges []string    `json:"challenges"`
	Solutions  []flexInt64 `json:"solutions"`
	Signature  string      `json:"signature"`
	Took       flexInt64   `json:"took"`
	SolveMs    flexInt64   `json:"solve_ms"`
	ElapsedMs  flexInt64   `json:"elapsed_ms"`
}

// splitPowV2Params splits total work maxNumber into K independent sub-puzzles
// of size subMax to tighten solve-time tail variance (Erlang-k distribution).
func splitPowV2Params(maxNumber int) (count int, subMax int) {
	if maxNumber <= 0 {
		maxNumber = powV2DefaultMaxNumber
	}
	count = powV2BaseCount
	if maxNumber >= powV2HighWorkCutoff {
		count = powV2HighCount
	}
	subMax = maxNumber / count
	if subMax < 1 {
		subMax = 1
	}
	if subMax > powV2MaxAllowedSubMax {
		subMax = powV2MaxAllowedSubMax
	}
	return count, subMax
}

// IssuePowV2 issues a multi-sub-puzzle wordyeah-pow-v2 challenge bound to sitekey.
func (s *Service) IssuePowV2(sitekey string, maxNumber int, ttlSec int, now time.Time) (*IssuedChallenge, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if ttlSec <= 0 {
		ttlSec = 300
	}
	return s.issuePowV2(IssueParams{
		Provider:  ProviderPowV2,
		Sitekey:   sitekey,
		MaxNumber: maxNumber,
	}, now.Add(time.Duration(ttlSec)*time.Second).Unix())
}

type powV2IssuedSlab struct {
	issued     IssuedChallenge
	challenges [powV2HighCount]string
}

func (s *Service) issuePowV2(p IssueParams, expiresAt int64) (*IssuedChallenge, error) {
	count, subMax := splitPowV2Params(p.MaxNumber)
	action := SanitizeAction(p.Action)
	payloadHash := SanitizePayloadHash(p.PayloadHash)

	sb := getScratch()
	defer putScratch(sb)
	h := sha256Pool.Get().(hash.Hash)
	defer sha256Pool.Put(h)

	if _, err := rand.Read(sb.sum[:16]); err != nil {
		return nil, err
	}
	hex.Encode(sb.hexOut[:32], sb.sum[:16])

	// Build salt directly into sb.decodeBuf (which becomes the single-slab output arena:
	// [salt | ch0(64) | ... | ch_{count-1}(64) | signature(64)]).
	arenaBuf := append(sb.decodeBuf[:0], sb.hexOut[:32]...)
	arenaBuf = append(arenaBuf, "?expires="...)
	arenaBuf = strconv.AppendInt(arenaBuf, expiresAt, 10)
	arenaBuf = append(arenaBuf, "&sitekey="...)
	arenaBuf = appendQueryEscaped(arenaBuf, p.Sitekey)
	arenaBuf = append(arenaBuf, "&count="...)
	arenaBuf = strconv.AppendInt(arenaBuf, int64(count), 10)
	arenaBuf = append(arenaBuf, "&submax="...)
	arenaBuf = strconv.AppendInt(arenaBuf, int64(subMax), 10)
	if action != "" {
		arenaBuf = append(arenaBuf, "&action="...)
		arenaBuf = appendQueryEscaped(arenaBuf, action)
	}
	if payloadHash != "" {
		arenaBuf = append(arenaBuf, "&ph="...)
		arenaBuf = appendQueryEscaped(arenaBuf, payloadHash)
	}
	saltLen := len(arenaBuf)

	// Prepare signing message in sb.b64Src: salt|ch0,ch1,...,ch_{k-1}
	signMsg := append(sb.b64Src[:0], arenaBuf[:saltLen]...)
	signMsg = append(signMsg, '|')

	for i := 0; i < count; i++ {
		sol, err := randomInt64(sb, int64(subMax))
		if err != nil {
			return nil, fmt.Errorf("random sub-puzzle solution: %w", err)
		}
		sb.buf = append(sb.buf[:0], arenaBuf[:saltLen]...)
		sb.buf = append(sb.buf, ':')
		sb.buf = strconv.AppendInt(sb.buf, int64(i), 10)
		sb.buf = append(sb.buf, ':')
		sb.buf = strconv.AppendInt(sb.buf, sol, 10)
		h.Reset()
		_, _ = h.Write(sb.buf)
		h.Sum(sb.sum[:0])
		hex.Encode(sb.hexOut[:], sb.sum[:])
		arenaBuf = append(arenaBuf, sb.hexOut[:]...)
		if i > 0 {
			signMsg = append(signMsg, ',')
		}
		signMsg = append(signMsg, sb.hexOut[:]...)
	}

	s.signPrimaryInto(sb.sum[:0], sb, h, signMsg)
	hex.Encode(sb.hexOut[:], sb.sum[:])
	arenaBuf = append(arenaBuf, sb.hexOut[:]...)
	sb.decodeBuf = arenaBuf
	sb.b64Src = signMsg

	// Single string allocation for salt + all sub-challenges + signature.
	arena := string(arenaBuf)
	salt := arena[:saltLen]
	sigStart := saltLen + count*sha256.Size*2
	signature := arena[sigStart:]

	slab := &powV2IssuedSlab{}
	var challenges []string
	if count <= len(slab.challenges) {
		challenges = slab.challenges[:count]
	} else {
		challenges = make([]string, count)
	}
	for i := 0; i < count; i++ {
		off := saltLen + i*sha256.Size*2
		challenges[i] = arena[off : off+sha256.Size*2]
	}

	slab.issued = IssuedChallenge{
		ChallengeID: signature,
		Provider:    ProviderPowV2,
		ExpiresAt:   expiresAt,
		Action:      action,
		Challenge: map[string]any{
			"algorithm":  "SHA-256",
			"version":    2,
			"salt":       salt,
			"count":      count,
			"submax":     subMax,
			"challenges": challenges,
			"signature":  signature,
		},
	}
	return &slab.issued, nil
}

// VerifyPowV2 verifies a wordyeah-pow-v2 token payload with strict sitekey binding.
func (s *Service) VerifyPowV2(payload any, expectedSitekey string, now time.Time) VerifyResult {
	return s.VerifyPayload(payload, ProviderPowV2, expectedSitekey, now)
}

func (s *Service) verifyPowV2Parsed(sb *cryptoScratch, pt *parsedToken, expectedSitekey string, now time.Time) VerifyResult {
	res := VerifyResult{Provider: ProviderPowV2}
	if alg := bytes.TrimSpace(pt.algorithm); len(alg) > 0 && !bytes.EqualFold(alg, []byte("SHA-256")) {
		res.Reason = "invalid_parameters"
		return res
	}
	if pt.version.set && pt.version.val != 2 {
		res.Reason = "invalid_parameters"
		return res
	}
	salt, signature := bytes.TrimSpace(pt.salt), bytes.TrimSpace(pt.signature)
	if len(salt) == 0 || len(signature) == 0 || pt.challengeCnt == 0 || pt.solutionCnt == 0 {
		res.Reason = "missing_fields"
		return res
	}

	meta, err := parseSaltQueryBytes(salt)
	if err != nil || !meta.hasExp || !meta.hasCount || !meta.hasSubMax {
		res.ChallengeID, res.Reason = string(signature), "invalid_parameters"
		return res
	}
	count, subMax := meta.count, meta.subMax
	if count < 1 || count > powV2MaxAllowedCount || subMax < 1 || subMax > powV2MaxAllowedSubMax ||
		(pt.count.set && pt.count.val != int64(count)) ||
		(pt.subMax.set && pt.subMax.val != int64(subMax)) ||
		pt.challengeCnt != count || pt.solutionCnt != count {
		res.ChallengeID, res.Reason = string(signature), "invalid_parameters"
		return res
	}
	if expectedSitekey != "" && (len(meta.sitekey) == 0 || !constantTimeEqualBytesString(meta.sitekey, expectedSitekey)) {
		res.ChallengeID, res.Reason = string(signature), "invalid_parameters"
		return res
	}

	h := sha256Pool.Get().(hash.Hash)
	defer sha256Pool.Put(h)

	sb.buf = append(sb.buf[:0], salt...)
	sb.buf = append(sb.buf, '|')
	for i := 0; i < count; i++ {
		if i > 0 {
			sb.buf = append(sb.buf, ',')
		}
		sb.buf = append(sb.buf, bytes.TrimSpace(sb.powChallenges[i])...)
	}
	if !verifyKeyRingPooledBytes(h, sb, s.keys, sb.buf, signature) {
		res.ChallengeID, res.Reason = string(signature), "invalid_signature"
		return res
	}
	if now.Unix() > meta.expires {
		res.ChallengeID, res.Reason = string(signature), "challenge_expired"
		return res
	}

	for i := 0; i < count; i++ {
		sol := sb.powSolutions[i]
		if !sol.set || sol.val < 0 || sol.val > int64(subMax) {
			res.ChallengeID, res.Reason = string(signature), "invalid_number"
			return res
		}
		target := bytes.TrimSpace(sb.powChallenges[i])
		if len(target) != sha256.Size*2 {
			res.ChallengeID, res.Reason = string(signature), "invalid_solution"
			return res
		}
		sb.buf = appendPowV2HashInputBytes(sb.buf[:0], salt, i, sol.val)
		h.Reset()
		_, _ = h.Write(sb.buf)
		h.Sum(sb.sum[:0])
		hex.Encode(sb.hexOut[:], sb.sum[:])
		if subtle.ConstantTimeCompare(sb.hexOut[:], target) != 1 {
			res.ChallengeID, res.Reason = string(signature), "invalid_solution"
			return res
		}
	}

	sigStr := string(signature)
	res.Valid, res.Reason, res.ChallengeID = true, "verified", sigStr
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
	res.ReplayKey = "powv2:" + sigStr
	return res
}

func (s *Service) verifyPowV2Wire(sb *cryptoScratch, w *powV2VerifyWire, expectedSitekey string, now time.Time) VerifyResult {
	if len(w.Challenges) > powV2MaxAllowedCount || len(w.Solutions) > powV2MaxAllowedCount {
		return VerifyResult{Valid: false, Reason: "invalid_parameters", Provider: ProviderPowV2}
	}
	for i, ch := range w.Challenges {
		sb.powChallenges[i] = []byte(ch)
	}
	copy(sb.powSolutions[:], w.Solutions)
	pt := parsedToken{
		algorithm: []byte(w.Algorithm), provider: []byte(w.Provider), version: w.Version,
		salt: []byte(w.Salt), count: w.Count, subMax: w.SubMax, signature: []byte(w.Signature),
		took: w.Took, solveMs: w.SolveMs, elapsedMs: w.ElapsedMs,
		challengeCnt: len(w.Challenges), solutionCnt: len(w.Solutions),
	}
	return s.verifyPowV2Parsed(sb, &pt, expectedSitekey, now)
}

func (s *Service) verifyPowV2Map(m map[string]any, expectedSitekey string, now time.Time) VerifyResult {
	var w powV2VerifyWire
	w.Algorithm, w.Provider = getString(m, "algorithm"), getString(m, "provider")
	w.Salt, w.Signature = getString(m, "salt"), getString(m, "signature")
	if v, ok := getInt64(m, "version"); ok {
		w.Version = flexInt64{val: v, set: true}
	}
	if v, ok := getInt64(m, "count"); ok {
		w.Count = flexInt64{val: v, set: true}
	}
	if v, ok := getInt64(m, "submax"); ok {
		w.SubMax = flexInt64{val: v, set: true}
	}
	switch rawCh := m["challenges"].(type) {
	case []string:
		w.Challenges = rawCh
	case []any:
		w.Challenges = make([]string, 0, len(rawCh))
		for _, item := range rawCh {
			str, ok := item.(string)
			if !ok {
				return VerifyResult{Valid: false, Reason: "invalid_parameters", Provider: ProviderPowV2}
			}
			w.Challenges = append(w.Challenges, str)
		}
	}
	w.Solutions = extractSolutionsFromMap(m["solutions"])
	if v := extractPayloadSolveMs(m); v > 0 {
		w.SolveMs = flexInt64{val: v, set: true}
	}
	sb := getScratch()
	defer putScratch(sb)
	return s.verifyPowV2Wire(sb, &w, expectedSitekey, now)
}

func extractSolutionsFromMap(raw any) []flexInt64 {
	switch s := raw.(type) {
	case []int:
		out := make([]flexInt64, len(s))
		for i, n := range s {
			out[i] = flexInt64{val: int64(n), set: true}
		}
		return out
	case []int64:
		out := make([]flexInt64, len(s))
		for i, n := range s {
			out[i] = flexInt64{val: n, set: true}
		}
		return out
	case []any:
		out := make([]flexInt64, len(s))
		for i, item := range s {
			if n, ok := getInt64(map[string]any{"v": item}, "v"); ok {
				out[i] = flexInt64{val: n, set: true}
			}
		}
		return out
	default:
		return nil
	}
}

func appendPowV2HashInput(dst []byte, salt string, idx int, sol int64) []byte {
	return appendPowV2HashInputBytes(dst, []byte(salt), idx, sol)
}

func appendPowV2HashInputBytes(dst, salt []byte, idx int, sol int64) []byte {
	dst = append(dst, salt...)
	dst = append(dst, ':')
	dst = strconv.AppendInt(dst, int64(idx), 10)
	dst = append(dst, ':')
	return strconv.AppendInt(dst, sol, 10)
}
