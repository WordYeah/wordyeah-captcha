package adaptive

import (
	"encoding/json"
	"reflect"
	"testing"
)

func boolPtr(v bool) *bool {
	if v {
		return &sigBoolTrue
	}
	return &sigBoolFalse
}

func TestEvaluateMicroSignalsDeterministicRulesAndClamping(t *testing.T) {
	cases := []struct {
		name         string
		sig          MicroSignals
		solveAnomaly bool
		want         SignalAssessment
	}{
		{
			name:         "legacy_absent_signals_and_no_anomaly",
			sig:          MicroSignals{Present: false, Webdriver: false, DwellMs: 0},
			solveAnomaly: false,
			want: SignalAssessment{
				Score:       0,
				Level:       SignalLevelLow,
				Flags:       nil,
				SubnetBoost: 0,
			},
		},
		{
			name: "normal_human_interacted_visible",
			sig: MicroSignals{
				Present:    true,
				DwellMs:    680,
				Interacted: boolPtr(true),
				Webdriver:  false,
				Hidden:     false,
			},
			solveAnomaly: false,
			want: SignalAssessment{
				Score:       0,
				Level:       SignalLevelLow,
				Flags:       nil,
				SubnetBoost: 0,
			},
		},
		{
			name: "fast_human_with_trusted_interaction_not_flagged",
			sig: MicroSignals{
				Present:    true,
				DwellMs:    40,
				Interacted: boolPtr(true),
				Webdriver:  false,
				Hidden:     false,
			},
			solveAnomaly: false,
			want: SignalAssessment{
				Score:       0,
				Level:       SignalLevelLow,
				Flags:       nil,
				SubnetBoost: 0,
			},
		},
		{
			name: "boundary_dwell_120ms_not_instant",
			sig: MicroSignals{
				Present:    true,
				DwellMs:    120,
				Interacted: boolPtr(false),
			},
			solveAnomaly: false,
			want: SignalAssessment{
				Score:       0,
				Level:       SignalLevelLow,
				Flags:       nil,
				SubnetBoost: 0,
			},
		},
		{
			name: "instant_uninteracted_119ms_elevated_no_subnet_boost",
			sig: MicroSignals{
				Present:    true,
				DwellMs:    119,
				Interacted: boolPtr(false),
			},
			solveAnomaly: false,
			want: SignalAssessment{
				Score:       25,
				Level:       SignalLevelElevated,
				Flags:       []string{FlagInstantNoInteraction},
				SubnetBoost: 0,
			},
		},
		{
			name: "background_uninteracted_alone_low",
			sig: MicroSignals{
				Present:    true,
				DwellMs:    500,
				Interacted: boolPtr(false),
				Hidden:     true,
			},
			solveAnomaly: false,
			want: SignalAssessment{
				Score:       20,
				Level:       SignalLevelLow,
				Flags:       []string{FlagBackgroundUninteracted},
				SubnetBoost: 0,
			},
		},
		{
			name: "instant_plus_background_score_45_elevated_no_subnet_boost",
			sig: MicroSignals{
				Present:    true,
				DwellMs:    0,
				Interacted: boolPtr(false),
				Hidden:     true,
			},
			solveAnomaly: false,
			want: SignalAssessment{
				Score:       45,
				Level:       SignalLevelElevated,
				Flags:       []string{FlagInstantNoInteraction, FlagBackgroundUninteracted},
				SubnetBoost: 0,
			},
		},
		{
			name: "webdriver_alone_elevated_with_subnet_boost_15",
			sig: MicroSignals{
				Present:    true,
				DwellMs:    800,
				Interacted: boolPtr(true),
				Webdriver:  true,
			},
			solveAnomaly: false,
			want: SignalAssessment{
				Score:       35,
				Level:       SignalLevelElevated,
				Flags:       []string{FlagAutomationWebdriver},
				SubnetBoost: 15,
			},
		},
		{
			name:         "solve_anomaly_alone_without_signals",
			sig:          MicroSignals{Present: false},
			solveAnomaly: true,
			want: SignalAssessment{
				Score:       25,
				Level:       SignalLevelElevated,
				Flags:       []string{FlagSolveTimeAnomaly},
				SubnetBoost: 0,
			},
		},
		{
			name: "instant_plus_solve_anomaly_score_50_high_with_subnet_boost_15",
			sig: MicroSignals{
				Present:    true,
				DwellMs:    15,
				Interacted: boolPtr(false),
			},
			solveAnomaly: true,
			want: SignalAssessment{
				Score:       50,
				Level:       SignalLevelHigh,
				Flags:       []string{FlagInstantNoInteraction, FlagSolveTimeAnomaly},
				SubnetBoost: 15,
			},
		},
		{
			name: "webdriver_instant_solve_anomaly_score_85_high",
			sig: MicroSignals{
				Present:    true,
				DwellMs:    10,
				Interacted: boolPtr(false),
				Webdriver:  true,
			},
			solveAnomaly: true,
			want: SignalAssessment{
				Score: 85,
				Level: SignalLevelHigh,
				Flags: []string{
					FlagAutomationWebdriver,
					FlagInstantNoInteraction,
					FlagSolveTimeAnomaly,
				},
				SubnetBoost: 15,
			},
		},
		{
			name: "all_four_flags_clamped_to_100",
			sig: MicroSignals{
				Present:    true,
				DwellMs:    0,
				Interacted: boolPtr(false),
				Webdriver:  true,
				Hidden:     true,
			},
			solveAnomaly: true,
			want: SignalAssessment{
				Score: 100,
				Level: SignalLevelHigh,
				Flags: []string{
					FlagAutomationWebdriver,
					FlagInstantNoInteraction,
					FlagBackgroundUninteracted,
					FlagSolveTimeAnomaly,
				},
				SubnetBoost: 15,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluateMicroSignals(tc.sig, tc.solveAnomaly)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("EvaluateMicroSignals(%+v, %v) = %+v, want %+v", tc.sig, tc.solveAnomaly, got, tc.want)
			}
		})
	}
}

func TestParseMicroSignalsJSONAndTokenExtraction(t *testing.T) {
	if got := ClampMicroSignalDwellMs(-100); got != 0 {
		t.Fatalf("ClampMicroSignalDwellMs(-100) = %d, want 0", got)
	}
	if got := ClampMicroSignalDwellMs(999999); got != MaxMicroSignalDwellMs {
		t.Fatalf("ClampMicroSignalDwellMs(999999) = %d, want %d", got, MaxMicroSignalDwellMs)
	}

	var sigNull MicroSignals
	if err := json.Unmarshal([]byte("null"), &sigNull); err != nil || sigNull.Present {
		t.Fatalf("expected null signals to leave Present=false, err=%v sig=%+v", err, sigNull)
	}

	var sigClamped MicroSignals
	if err := json.Unmarshal([]byte(`{"dwell_ms":950000,"interacted":false,"webdriver":true,"hidden":true,"extra":{"ignored":[1,2]}}`), &sigClamped); err != nil {
		t.Fatalf("UnmarshalJSON failed: %v", err)
	}
	if !sigClamped.Present || sigClamped.DwellMs != MaxMicroSignalDwellMs || sigClamped.Interacted == nil || *sigClamped.Interacted || !sigClamped.Webdriver || !sigClamped.Hidden {
		t.Fatalf("unexpected clamped signals: %+v", sigClamped)
	}

	var sigNeg MicroSignals
	if err := json.Unmarshal([]byte(`{"dwell_ms":-25,"interacted":true}`), &sigNeg); err != nil {
		t.Fatalf("UnmarshalJSON negative dwell failed: %v", err)
	}
	if !sigNeg.Present || sigNeg.DwellMs != 0 || sigNeg.Interacted == nil || !*sigNeg.Interacted {
		t.Fatalf("unexpected negative dwell clamp: %+v", sigNeg)
	}

	// Token without signals returns Present=false in 0 allocations.
	noSigTok := []byte(`{"algorithm":"SHA-256","challenge":"abc","number":42,"salt":"s","signature":"sig"}`)
	if extracted, ok := ExtractSignalsFieldFromObjectJSON(noSigTok); ok || extracted.Present {
		t.Fatalf("expected ok=false when signals field is absent, got ok=%v sig=%+v", ok, extracted)
	}

	// Token with embedded signals extracts cleanly.
	withSigTok := []byte(`{"algorithm":"SHA-256","challenge":"abc","number":42,"signals":{"dwell_ms":35,"interacted":false,"webdriver":true,"hidden":false},"signature":"sig"}`)
	extracted, ok := ExtractSignalsFieldFromObjectJSON(withSigTok)
	if !ok || !extracted.Present || extracted.DwellMs != 35 || extracted.Interacted == nil || *extracted.Interacted || !extracted.Webdriver || extracted.Hidden {
		t.Fatalf("unexpected extracted token signals: ok=%v sig=%+v", ok, extracted)
	}
}

func TestEvaluateMicroSignalsZeroAllocs(t *testing.T) {
	humanSig := MicroSignals{
		Present:    true,
		DwellMs:    450,
		Interacted: boolPtr(true),
		Webdriver:  false,
		Hidden:     false,
	}
	botSig := MicroSignals{
		Present:    true,
		DwellMs:    12,
		Interacted: boolPtr(false),
		Webdriver:  true,
		Hidden:     true,
	}
	legacySig := MicroSignals{Present: false}

	allocsHuman := testing.AllocsPerRun(1000, func() {
		a := EvaluateMicroSignals(humanSig, false)
		if a.Level != SignalLevelLow || a.Score != 0 {
			t.Fatal("unexpected human assessment")
		}
	})
	allocsBot := testing.AllocsPerRun(1000, func() {
		a := EvaluateMicroSignals(botSig, true)
		if a.Level != SignalLevelHigh || a.SubnetBoost != 15 || len(a.Flags) != 4 {
			t.Fatal("unexpected bot assessment")
		}
	})
	allocsLegacy := testing.AllocsPerRun(1000, func() {
		a := EvaluateMicroSignals(legacySig, false)
		if a.Level != SignalLevelLow {
			t.Fatal("unexpected legacy assessment")
		}
	})
	if allocsHuman != 0 || allocsBot != 0 || allocsLegacy != 0 {
		t.Fatalf("expected 0 allocs/op, got human=%v bot=%v legacy=%v", allocsHuman, allocsBot, allocsLegacy)
	}
}

func BenchmarkEvaluateMicroSignals(b *testing.B) {
	sig := MicroSignals{
		Present:    true,
		DwellMs:    520,
		Interacted: boolPtr(true),
		Webdriver:  false,
		Hidden:     false,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := EvaluateMicroSignals(sig, false)
		if res.Score != 0 || res.Level != SignalLevelLow {
			b.Fatal("unexpected evaluation result")
		}
	}
}

func BenchmarkEvaluateMicroSignalsElevatedWebdriver(b *testing.B) {
	sig := MicroSignals{
		Present:    true,
		DwellMs:    15,
		Interacted: boolPtr(false),
		Webdriver:  true,
		Hidden:     true,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := EvaluateMicroSignals(sig, true)
		if res.Level != SignalLevelHigh || res.SubnetBoost != 15 {
			b.Fatal("unexpected high evaluation result")
		}
	}
}
