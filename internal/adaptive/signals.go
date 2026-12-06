package adaptive

import (
	"bytes"
	"errors"
	"math"
	"strconv"
)

const (
	// MaxMicroSignalDwellMs is the upper clamp bound (5 minutes) for transient widget dwell duration.
	MaxMicroSignalDwellMs int64 = 300000
	// InstantDwellThreshold is the dwell threshold (ms) below which uninteracted triggers count as instant.
	InstantDwellThreshold int64 = 120

	SignalLevelLow      = "low"
	SignalLevelElevated = "elevated"
	SignalLevelHigh     = "high"

	FlagAutomationWebdriver    = "automation_webdriver"
	FlagInstantNoInteraction   = "instant_no_interaction"
	FlagBackgroundUninteracted = "background_uninteracted"
	FlagSolveTimeAnomaly       = "solve_time_anomaly"

	MicroSignalSubnetBoost = 15

	maxSignalsJSONDepth = 8
)

var (
	sigBoolTrue  = true
	sigBoolFalse = false

	keySignalsLiteral = []byte(`"signals"`)

	errMalformedSignalsJSON = errors.New("malformed micro-signals json")

	signalFlagTable [16][]string
)

func init() {
	names := [4]string{
		FlagAutomationWebdriver,
		FlagInstantNoInteraction,
		FlagBackgroundUninteracted,
		FlagSolveTimeAnomaly,
	}
	for mask := 1; mask < len(signalFlagTable); mask++ {
		flags := make([]string, 0, 4)
		for bit := 0; bit < 4; bit++ {
			if (mask & (1 << bit)) != 0 {
				flags = append(flags, names[bit])
			}
		}
		signalFlagTable[mask] = flags[:len(flags):len(flags)]
	}
}

// MicroSignals holds strictly transient, non-identifying, zero-fingerprint behavioral hints
// scoped to a single PoW verification attempt.
type MicroSignals struct {
	DwellMs    int64 `json:"dwell_ms"`
	Interacted *bool `json:"interacted,omitempty"`
	Webdriver  bool  `json:"webdriver,omitempty"`
	Hidden     bool  `json:"hidden,omitempty"`
	Present    bool  `json:"-"`
}

// SignalAssessment represents the deterministic risk evaluation of MicroSignals + PoW solve timing.
type SignalAssessment struct {
	Score       int
	Level       string
	Flags       []string
	SubnetBoost int
}

// ClampMicroSignalDwellMs clamps a dwell duration (in ms) into 0..300000.
func ClampMicroSignalDwellMs(ms int64) int64 {
	if ms < 0 {
		return 0
	}
	if ms > MaxMicroSignalDwellMs {
		return MaxMicroSignalDwellMs
	}
	return ms
}

// UnmarshalJSON parses a JSON micro-signals object with zero-PII field filtering and dwell clamping.
func (m *MicroSignals) UnmarshalJSON(data []byte) error {
	parsed, err := ParseMicroSignalsJSON(data)
	if err != nil {
		return err
	}
	*m = parsed
	return nil
}

// EvaluateMicroSignals deterministically scores transient MicroSignals and solve-speed anomalies.
// Executes with 0 heap allocations.
func EvaluateMicroSignals(sig MicroSignals, solveAnomaly bool) SignalAssessment {
	if !sig.Present && !solveAnomaly {
		return SignalAssessment{Score: 0, Level: SignalLevelLow}
	}

	score := 0
	mask := 0

	if sig.Webdriver {
		score += 35
		mask |= 1
	}
	if sig.Present && sig.DwellMs >= 0 && sig.DwellMs < InstantDwellThreshold && sig.Interacted != nil && !*sig.Interacted {
		score += 25
		mask |= 2
	}
	if sig.Hidden && sig.Interacted != nil && !*sig.Interacted {
		score += 20
		mask |= 4
	}
	if solveAnomaly {
		score += 25
		mask |= 8
	}

	if score < 0 {
		score = 0
	} else if score > 100 {
		score = 100
	}

	level := SignalLevelLow
	if score >= 50 {
		level = SignalLevelHigh
	} else if score >= 25 {
		level = SignalLevelElevated
	}

	subnetBoost := 0
	if sig.Webdriver || score >= 50 {
		subnetBoost = MicroSignalSubnetBoost
	}

	return SignalAssessment{
		Score:       score,
		Level:       level,
		Flags:       signalFlagTable[mask],
		SubnetBoost: subnetBoost,
	}
}

// ParseMicroSignalsJSON parses a JSON object containing optional micro-signal fields
// without reflection or heap allocations. Unknown fields are ignored and discarded.
func ParseMicroSignalsJSON(data []byte) (MicroSignals, error) {
	b := trimSigWS(data)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return MicroSignals{}, nil
	}
	sig, next, err := parseMicroSignalsAt(b, 0)
	if err != nil {
		return MicroSignals{}, err
	}
	if skipSigWS(b, next) != len(b) {
		return MicroSignals{}, errMalformedSignalsJSON
	}
	return sig, nil
}

// ExtractSignalsFieldFromObjectJSON scans a top-level JSON object (such as a decoded PoW token)
// for an optional "signals" field. Returns (MicroSignals{}, false) with 0 allocations when absent.
func ExtractSignalsFieldFromObjectJSON(obj []byte) (MicroSignals, bool) {
	if !bytes.Contains(obj, keySignalsLiteral) {
		return MicroSignals{}, false
	}
	i := skipSigWS(obj, 0)
	if i >= len(obj) || obj[i] != '{' {
		return MicroSignals{}, false
	}
	i = skipSigWS(obj, i+1)
	if i < len(obj) && obj[i] == '}' {
		return MicroSignals{}, false
	}

	for {
		key, hasEsc, next, err := scanSigRawString(obj, i)
		if err != nil {
			return MicroSignals{}, false
		}
		i = skipSigWS(obj, next)
		if i >= len(obj) || obj[i] != ':' {
			return MicroSignals{}, false
		}
		i = skipSigWS(obj, i+1)
		if i >= len(obj) {
			return MicroSignals{}, false
		}

		if !hasEsc && string(key) == "signals" {
			if i+4 <= len(obj) && string(obj[i:i+4]) == "null" {
				return MicroSignals{}, false
			}
			sig, _, err := parseMicroSignalsAt(obj, i)
			if err != nil || !sig.Present {
				return MicroSignals{}, false
			}
			return sig, true
		}

		valEnd, err := skipSigJSONValue(obj, i, 0)
		if err != nil {
			return MicroSignals{}, false
		}
		i = skipSigWS(obj, valEnd)
		if i >= len(obj) {
			return MicroSignals{}, false
		}
		if obj[i] == '}' {
			return MicroSignals{}, false
		}
		if obj[i] != ',' {
			return MicroSignals{}, false
		}
		i = skipSigWS(obj, i+1)
	}
}

func parseMicroSignalsAt(b []byte, start int) (MicroSignals, int, error) {
	i := skipSigWS(b, start)
	if i >= len(b) {
		return MicroSignals{}, i, errMalformedSignalsJSON
	}
	if i+4 <= len(b) && string(b[i:i+4]) == "null" {
		return MicroSignals{}, i + 4, nil
	}
	if b[i] != '{' {
		return MicroSignals{}, i, errMalformedSignalsJSON
	}

	out := MicroSignals{
		Present: true,
		DwellMs: -1,
	}

	i = skipSigWS(b, i+1)
	if i < len(b) && b[i] == '}' {
		return out, i + 1, nil
	}

	for {
		key, hasEsc, next, err := scanSigRawString(b, i)
		if err != nil {
			return MicroSignals{}, next, err
		}
		i = skipSigWS(b, next)
		if i >= len(b) || b[i] != ':' {
			return MicroSignals{}, i, errMalformedSignalsJSON
		}
		i = skipSigWS(b, i+1)
		if i >= len(b) {
			return MicroSignals{}, i, errMalformedSignalsJSON
		}

		if !hasEsc {
			switch string(key) {
			case "dwell_ms":
				ms, set, end, err := parseSigInt64OrNull(b, i)
				if err != nil {
					return MicroSignals{}, end, err
				}
				if set {
					out.DwellMs = ClampMicroSignalDwellMs(ms)
				} else {
					out.DwellMs = -1
				}
				i = end
			case "interacted":
				ptr, end, err := parseSigBoolPtr(b, i)
				if err != nil {
					return MicroSignals{}, end, err
				}
				out.Interacted = ptr
				i = end
			case "webdriver":
				ptr, end, err := parseSigBoolPtr(b, i)
				if err != nil {
					return MicroSignals{}, end, err
				}
				out.Webdriver = ptr != nil && *ptr
				i = end
			case "hidden":
				ptr, end, err := parseSigBoolPtr(b, i)
				if err != nil {
					return MicroSignals{}, end, err
				}
				out.Hidden = ptr != nil && *ptr
				i = end
			default:
				end, err := skipSigJSONValue(b, i, 0)
				if err != nil {
					return MicroSignals{}, end, err
				}
				i = end
			}
		} else {
			end, err := skipSigJSONValue(b, i, 0)
			if err != nil {
				return MicroSignals{}, end, err
			}
			i = end
		}

		i = skipSigWS(b, i)
		if i >= len(b) {
			return MicroSignals{}, i, errMalformedSignalsJSON
		}
		if b[i] == '}' {
			return out, i + 1, nil
		}
		if b[i] != ',' {
			return MicroSignals{}, i, errMalformedSignalsJSON
		}
		i = skipSigWS(b, i+1)
		if i >= len(b) || b[i] == '}' {
			return MicroSignals{}, i, errMalformedSignalsJSON
		}
	}
}

func parseSigBoolPtr(b []byte, i int) (*bool, int, error) {
	if i+4 <= len(b) && string(b[i:i+4]) == "true" {
		return &sigBoolTrue, i + 4, nil
	}
	if i+5 <= len(b) && string(b[i:i+5]) == "false" {
		return &sigBoolFalse, i + 5, nil
	}
	if i+4 <= len(b) && string(b[i:i+4]) == "null" {
		return nil, i + 4, nil
	}
	return nil, i, errMalformedSignalsJSON
}

func parseSigInt64OrNull(b []byte, i int) (int64, bool, int, error) {
	if i >= len(b) {
		return 0, false, i, errMalformedSignalsJSON
	}
	if i+4 <= len(b) && string(b[i:i+4]) == "null" {
		return 0, false, i + 4, nil
	}
	if b[i] == '"' {
		raw, hasEsc, next, err := scanSigRawString(b, i)
		if err != nil || hasEsc {
			return 0, false, next, errMalformedSignalsJSON
		}
		trimmed := trimSigWS(raw)
		if len(trimmed) == 0 {
			return 0, false, next, nil
		}
		val, _, ok := parseSigNumberBytes(trimmed)
		if !ok {
			return 0, false, next, errMalformedSignalsJSON
		}
		return val, true, next, nil
	}
	numBytes, next, err := scanSigNumber(b, i)
	if err != nil {
		return 0, false, next, err
	}
	val, _, ok := parseSigNumberBytes(numBytes)
	if !ok {
		return 0, false, next, errMalformedSignalsJSON
	}
	return val, true, next, nil
}

func parseSigNumberBytes(num []byte) (int64, bool, bool) {
	if len(num) == 0 {
		return 0, false, false
	}
	isFloat := false
	for _, c := range num {
		if c == '.' || c == 'e' || c == 'E' {
			isFloat = true
			break
		}
	}
	if !isFloat {
		neg := false
		idx := 0
		if num[0] == '-' {
			neg = true
			idx = 1
		} else if num[0] == '+' {
			idx = 1
		}
		if idx >= len(num) {
			return 0, false, false
		}
		var acc uint64
		for ; idx < len(num); idx++ {
			c := num[idx]
			if c < '0' || c > '9' {
				return 0, false, false
			}
			d := uint64(c - '0')
			if acc > (uint64(math.MaxInt64)-d)/10 {
				if neg {
					return math.MinInt64, false, true
				}
				return math.MaxInt64, false, true
			}
			acc = acc*10 + d
		}
		if neg {
			return -int64(acc), false, true
		}
		return int64(acc), false, true
	}
	fv, err := strconv.ParseFloat(string(num), 64)
	if err != nil || math.IsNaN(fv) || math.IsInf(fv, 0) {
		return 0, true, false
	}
	if fv >= float64(math.MaxInt64) {
		return math.MaxInt64, true, true
	}
	if fv <= float64(math.MinInt64) {
		return math.MinInt64, true, true
	}
	return int64(math.Round(fv)), true, true
}

func scanSigRawString(b []byte, i int) ([]byte, bool, int, error) {
	if i >= len(b) || b[i] != '"' {
		return nil, false, i, errMalformedSignalsJSON
	}
	start := i + 1
	hasEsc := false
	for j := start; j < len(b); j++ {
		c := b[j]
		if c == '"' {
			return b[start:j], hasEsc, j + 1, nil
		}
		if c < 0x20 {
			return nil, false, j, errMalformedSignalsJSON
		}
		if c == '\\' {
			hasEsc = true
			j++
			if j >= len(b) {
				return nil, false, j, errMalformedSignalsJSON
			}
			if b[j] == 'u' {
				if j+4 >= len(b) {
					return nil, false, j, errMalformedSignalsJSON
				}
				for k := 1; k <= 4; k++ {
					hc := b[j+k]
					if !((hc >= '0' && hc <= '9') || (hc >= 'a' && hc <= 'f') || (hc >= 'A' && hc <= 'F')) {
						return nil, false, j + k, errMalformedSignalsJSON
					}
				}
				j += 4
			} else {
				switch b[j] {
				case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				default:
					return nil, false, j, errMalformedSignalsJSON
				}
			}
		}
	}
	return nil, false, len(b), errMalformedSignalsJSON
}

func scanSigNumber(b []byte, i int) ([]byte, int, error) {
	start := i
	if i < len(b) && b[i] == '-' {
		i++
	}
	if i >= len(b) {
		return nil, i, errMalformedSignalsJSON
	}
	if b[i] == '0' {
		i++
	} else if b[i] >= '1' && b[i] <= '9' {
		for i < len(b) && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	} else {
		return nil, i, errMalformedSignalsJSON
	}
	if i < len(b) && b[i] == '.' {
		i++
		if i >= len(b) || b[i] < '0' || b[i] > '9' {
			return nil, i, errMalformedSignalsJSON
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
			return nil, i, errMalformedSignalsJSON
		}
		for i < len(b) && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	}
	return b[start:i], i, nil
}

func skipSigJSONValue(b []byte, i int, depth int) (int, error) {
	if depth > maxSignalsJSONDepth || i >= len(b) {
		return i, errMalformedSignalsJSON
	}
	switch b[i] {
	case '"':
		_, _, next, err := scanSigRawString(b, i)
		return next, err
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		_, next, err := scanSigNumber(b, i)
		return next, err
	case 't':
		if i+4 <= len(b) && string(b[i:i+4]) == "true" {
			return i + 4, nil
		}
		return i, errMalformedSignalsJSON
	case 'f':
		if i+5 <= len(b) && string(b[i:i+5]) == "false" {
			return i + 5, nil
		}
		return i, errMalformedSignalsJSON
	case 'n':
		if i+4 <= len(b) && string(b[i:i+4]) == "null" {
			return i + 4, nil
		}
		return i, errMalformedSignalsJSON
	case '{':
		i = skipSigWS(b, i+1)
		if i < len(b) && b[i] == '}' {
			return i + 1, nil
		}
		for {
			_, _, next, err := scanSigRawString(b, i)
			if err != nil {
				return next, err
			}
			i = skipSigWS(b, next)
			if i >= len(b) || b[i] != ':' {
				return i, errMalformedSignalsJSON
			}
			i = skipSigWS(b, i+1)
			end, err := skipSigJSONValue(b, i, depth+1)
			if err != nil {
				return end, err
			}
			i = skipSigWS(b, end)
			if i >= len(b) {
				return i, errMalformedSignalsJSON
			}
			if b[i] == '}' {
				return i + 1, nil
			}
			if b[i] != ',' {
				return i, errMalformedSignalsJSON
			}
			i = skipSigWS(b, i+1)
			if i >= len(b) || b[i] == '}' {
				return i, errMalformedSignalsJSON
			}
		}
	case '[':
		i = skipSigWS(b, i+1)
		if i < len(b) && b[i] == ']' {
			return i + 1, nil
		}
		for {
			end, err := skipSigJSONValue(b, i, depth+1)
			if err != nil {
				return end, err
			}
			i = skipSigWS(b, end)
			if i >= len(b) {
				return i, errMalformedSignalsJSON
			}
			if b[i] == ']' {
				return i + 1, nil
			}
			if b[i] != ',' {
				return i, errMalformedSignalsJSON
			}
			i = skipSigWS(b, i+1)
			if i >= len(b) || b[i] == ']' {
				return i, errMalformedSignalsJSON
			}
		}
	default:
		return i, errMalformedSignalsJSON
	}
}

func skipSigWS(b []byte, i int) int {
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

func trimSigWS(b []byte) []byte {
	start := skipSigWS(b, 0)
	end := len(b)
	for end > start {
		switch b[end-1] {
		case ' ', '\t', '\r', '\n':
			end--
		default:
			return b[start:end]
		}
	}
	return b[start:end]
}
