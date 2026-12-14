package analyzer

import (
	"testing"

	"github.com/othmane/sigcheck/pkg/splitter"
)

func TestClassifySignature(t *testing.T) {
	tests := []struct {
		name     string
		match    splitter.Match
		expected SignatureType
	}{
		{
			name: "rdata with strings → STRING_MATCH",
			match: splitter.Match{
				Section: ".rdata",
				Context: splitter.MatchContext{
					NearbyStrings: []string{"kernel32.dll"},
				},
			},
			expected: SigStringMatch,
		},
		{
			name: "data with strings → STRING_MATCH",
			match: splitter.Match{
				Section: ".data",
				Context: splitter.MatchContext{
					NearbyStrings: []string{"sekurlsa::logonpasswords"},
				},
			},
			expected: SigStringMatch,
		},
		{
			name: "data without strings → DATA_PATTERN",
			match: splitter.Match{
				Section: ".data",
				Context: splitter.MatchContext{
					NearbyStrings: []string{},
				},
			},
			expected: SigDataPattern,
		},
		{
			name: "rdata without strings → DATA_PATTERN",
			match: splitter.Match{
				Section: ".rdata",
				Context: splitter.MatchContext{},
			},
			expected: SigDataPattern,
		},
		{
			name: "text with imports → IMPORT_TABLE",
			match: splitter.Match{
				Section: ".text",
				Context: splitter.MatchContext{
					Imports: []string{"VirtualAlloc"},
				},
			},
			expected: SigImportTable,
		},
		{
			name: "text without imports → CODE_PATTERN",
			match: splitter.Match{
				Section: ".text",
				Context: splitter.MatchContext{},
			},
			expected: SigCodePattern,
		},
		{
			name: "rsrc → RESOURCE",
			match: splitter.Match{
				Section: ".rsrc",
				Context: splitter.MatchContext{},
			},
			expected: SigResourceMatch,
		},
		{
			name: "empty section low offset → HEADER_ANOMALY",
			match: splitter.Match{
				Section: "",
				Offset:  0x50,
				Context: splitter.MatchContext{},
			},
			expected: SigHeaderAnomaly,
		},
		{
			name: "empty section high offset → UNKNOWN",
			match: splitter.Match{
				Section: "",
				Offset:  0x500,
				Context: splitter.MatchContext{},
			},
			expected: SigUnknown,
		},
		{
			name: "custom section → UNKNOWN",
			match: splitter.Match{
				Section: ".custom",
				Context: splitter.MatchContext{},
			},
			expected: SigUnknown,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := classifySignature(tt.match, &splitter.Result{})
			if result != tt.expected {
				t.Errorf("got %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestSignatureTypeString(t *testing.T) {
	tests := []struct {
		typ      SignatureType
		expected string
	}{
		{SigUnknown, "UNKNOWN"},
		{SigStringMatch, "STRING_MATCH"},
		{SigImportTable, "IMPORT_TABLE"},
		{SigCodePattern, "CODE_PATTERN"},
		{SigDataPattern, "DATA_PATTERN"},
		{SigResourceMatch, "RESOURCE"},
		{SigHeaderAnomaly, "HEADER_ANOMALY"},
		{SigCertificate, "CERTIFICATE"},
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			if tt.typ.String() != tt.expected {
				t.Errorf("got %q, want %q", tt.typ.String(), tt.expected)
			}
		})
	}
}

func TestCalculateConfidence(t *testing.T) {
	tests := []struct {
		length   int64
		expected float64
	}{
		{32, 0.95},
		{64, 0.95},
		{128, 0.80},
		{256, 0.80},
		{512, 0.60},
		{1024, 0.60},
		{2048, 0.40},
	}

	for _, tt := range tests {
		match := splitter.Match{Length: tt.length}
		conf := calculateConfidence(match)
		if conf != tt.expected {
			t.Errorf("length=%d: got %.2f, want %.2f", tt.length, conf, tt.expected)
		}
	}
}

func TestSuggestEvasion(t *testing.T) {
	tests := []struct {
		sigType  SignatureType
		contains string
	}{
		{SigStringMatch, "XOR-decode"},
		{SigImportTable, "GetProcAddress"},
		{SigCodePattern, "junk code"},
		{SigDataPattern, "XOR-encode"},
		{SigResourceMatch, "resource section"},
		{SigHeaderAnomaly, "PE header"},
		{SigCertificate, "certificate"},
		{SigUnknown, "Manual analysis"},
	}

	for _, tt := range tests {
		suggestion := suggestEvasion(tt.sigType, splitter.Match{})
		if !containsStr(suggestion, tt.contains) {
			t.Errorf("%v: expected suggestion to contain %q, got %q", tt.sigType, tt.contains, suggestion)
		}
	}
}

func TestFindRelatedAPIs(t *testing.T) {
	match := splitter.Match{
		Context: splitter.MatchContext{
			NearbyStrings: []string{"VirtualAlloc called here", "CreateRemoteThread injection"},
			Imports:       []string{"kernel32!GetProcAddress"},
		},
	}

	apis := findRelatedAPIs(match)
	expected := []string{"VirtualAlloc", "CreateRemoteThread", "GetProcAddress"}
	for _, exp := range expected {
		found := false
		for _, api := range apis {
			if api == exp {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected to find API %q", exp)
		}
	}
}

func TestAnalyze(t *testing.T) {
	result := &splitter.Result{
		Matches: []splitter.Match{
			{
				Offset:  0x1000,
				Length:  48,
				Section: ".text",
				Context: splitter.MatchContext{
					Imports: []string{"WriteProcessMemory"},
				},
			},
			{
				Offset:  0x5000,
				Length:  128,
				Section: ".data",
				Context: splitter.MatchContext{
					NearbyStrings: []string{"mimikatz"},
				},
			},
		},
	}

	analyses := Analyze(result)
	if len(analyses) != 2 {
		t.Fatalf("expected 2 analyses, got %d", len(analyses))
	}

	if analyses[0].SigType != SigImportTable {
		t.Errorf("first match: expected IMPORT_TABLE, got %v", analyses[0].SigType)
	}
	if analyses[0].Confidence != 0.95 {
		t.Errorf("first match: expected 0.95 confidence, got %.2f", analyses[0].Confidence)
	}

	if analyses[1].SigType != SigStringMatch {
		t.Errorf("second match: expected STRING_MATCH, got %v", analyses[1].SigType)
	}
	if analyses[1].Confidence != 0.80 {
		t.Errorf("second match: expected 0.80 confidence, got %.2f", analyses[1].Confidence)
	}
}

func TestDeduplicate(t *testing.T) {
	input := []string{"a", "b", "a", "c", "b", "d"}
	result := deduplicate(input)
	if len(result) != 4 {
		t.Fatalf("expected 4 unique items, got %d", len(result))
	}
	expected := []string{"a", "b", "c", "d"}
	for i, exp := range expected {
		if result[i] != exp {
			t.Errorf("index %d: got %q, want %q", i, result[i], exp)
		}
	}
}

func containsStr(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
