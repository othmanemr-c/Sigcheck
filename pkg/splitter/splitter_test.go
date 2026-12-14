package splitter

import (
	"testing"
)

func TestHexDump(t *testing.T) {
	data := []byte("Hello, World!123")
	result := hexDump(data, 0x100)

	// Should contain the base offset
	if !strContains(result, "00000100") {
		t.Error("hex dump should contain base offset 00000100")
	}

	// Should contain hex values for 'H' (0x48) 'e' (0x65)
	if !strContains(result, "48") || !strContains(result, "65") {
		t.Error("hex dump should contain hex values for 'H' and 'e'")
	}

	// Should contain ASCII sidebar with 'Hello'
	if !strContains(result, "Hello") {
		t.Error("hex dump should contain ASCII representation")
	}
}

func TestHexDumpShort(t *testing.T) {
	data := []byte{0x41, 0x42, 0x43} // ABC
	result := hexDump(data, 0)

	if !strContains(result, "41 42 43") {
		t.Errorf("expected hex bytes, got: %s", result)
	}
	if !strContains(result, "|ABC|") {
		t.Errorf("expected ASCII sidebar with ABC, got: %s", result)
	}
}

func TestHexDumpNonPrintable(t *testing.T) {
	data := []byte{0x00, 0x01, 0x7F, 0xFF}
	result := hexDump(data, 0)

	// Non-printable should be '.'
	if !strContains(result, "|....|") {
		t.Errorf("expected dots for non-printable, got: %s", result)
	}
}

func TestExtractStrings(t *testing.T) {
	data := []byte("abcdef\x00gh\x00longstring\x00xy\x00another_one\x00")

	strings := extractStrings(data, 6)
	if len(strings) != 3 {
		t.Fatalf("expected 3 strings (>=6 chars), got %d: %v", len(strings), strings)
	}

	expected := []string{"abcdef", "longstring", "another_one"}
	for i, exp := range expected {
		if strings[i] != exp {
			t.Errorf("index %d: got %q, want %q", i, strings[i], exp)
		}
	}
}

func TestExtractStringsDeduplicated(t *testing.T) {
	data := []byte("hello!\x00world!\x00hello!\x00")

	strings := extractStrings(data, 6)
	if len(strings) != 2 {
		t.Fatalf("expected 2 deduplicated strings, got %d: %v", len(strings), strings)
	}
}

func TestExtractStringsMinLength(t *testing.T) {
	data := []byte("ab\x00cdefgh\x00ij\x00")

	strings4 := extractStrings(data, 4)
	if len(strings4) != 1 {
		t.Fatalf("min=4: expected 1 string, got %d", len(strings4))
	}
	if strings4[0] != "cdefgh" {
		t.Errorf("expected 'cdefgh', got %q", strings4[0])
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()

	if cfg.MinSize != 64 {
		t.Errorf("default MinSize should be 64, got %d", cfg.MinSize)
	}
	if cfg.Workers != 4 {
		t.Errorf("default Workers should be 4, got %d", cfg.Workers)
	}
	if !cfg.PEAware {
		t.Error("default PEAware should be true")
	}
	if cfg.FindAll {
		t.Error("default FindAll should be false")
	}
	if cfg.Verbose {
		t.Error("default Verbose should be false")
	}
}

func TestScanEvent(t *testing.T) {
	ev := ScanEvent{
		ScanNumber: 5,
		Section:    ".text",
		Phase:      "binary_search",
		RangeLo:    0x1000,
		RangeHi:    0x2000,
	}

	if ev.ScanNumber != 5 {
		t.Error("ScanNumber mismatch")
	}
	if ev.Section != ".text" {
		t.Error("Section mismatch")
	}
	if ev.Phase != "binary_search" {
		t.Error("Phase mismatch")
	}
	if ev.RangeLo != 0x1000 || ev.RangeHi != 0x2000 {
		t.Error("Range mismatch")
	}
}

func TestBuildContext(t *testing.T) {
	// Create data with a known string at offset 100
	data := make([]byte, 300)
	copy(data[90:], []byte("TESTSTRING"))

	ctx := buildContext(data, 90, 10, nil)

	// Should have hex dump
	if ctx.HexDump == "" {
		t.Error("expected non-empty hex dump")
	}

	// Should find the string
	found := false
	for _, s := range ctx.NearbyStrings {
		if s == "TESTSTRING" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected to find TESTSTRING in nearby strings: %v", ctx.NearbyStrings)
	}

	// Without PE info, RVA should be 0
	if ctx.RVA != 0 {
		t.Errorf("expected RVA 0 without PE info, got 0x%X", ctx.RVA)
	}
}

func TestBuildContextClamps(t *testing.T) {
	// Test that buildContext handles edges without panicking
	data := make([]byte, 50)
	copy(data, []byte("ABCDEF"))

	// Near start — searchStart would go negative
	ctx := buildContext(data, 0, 10, nil)
	if ctx.HexDump == "" {
		t.Error("expected hex dump even at offset 0")
	}

	// Near end — searchEnd would exceed data length
	ctx = buildContext(data, 45, 5, nil)
	if ctx.HexDump == "" {
		t.Error("expected hex dump at end of data")
	}
}

func TestMatchFields(t *testing.T) {
	m := Match{
		Offset:     0x1000,
		Length:     56,
		Section:    ".text",
		ThreatName: "Trojan:Win32/TestThreat",
		Context: MatchContext{
			HexDump:       "hex data here",
			NearbyStrings: []string{"kernel32"},
			Imports:       []string{"VirtualAlloc"},
			RVA:           0x401000,
			Description:   "Code section",
		},
	}

	if m.Offset != 0x1000 {
		t.Error("Offset mismatch")
	}
	if m.ThreatName != "Trojan:Win32/TestThreat" {
		t.Error("ThreatName mismatch")
	}
	if m.Context.RVA != 0x401000 {
		t.Error("RVA mismatch")
	}
	if len(m.Context.Imports) != 1 || m.Context.Imports[0] != "VirtualAlloc" {
		t.Error("Imports mismatch")
	}
}

func TestResultFields(t *testing.T) {
	r := Result{
		FilePath:  "test.exe",
		FileSize:  1024,
		Detected:  true,
		ScanCount: 15,
		Matches: []Match{
			{Offset: 0x100, Length: 32, Section: ".text"},
		},
	}

	if !r.Detected {
		t.Error("expected Detected = true")
	}
	if r.ScanCount != 15 {
		t.Error("ScanCount mismatch")
	}
	if len(r.Matches) != 1 {
		t.Error("expected 1 match")
	}
}

func strContains(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
