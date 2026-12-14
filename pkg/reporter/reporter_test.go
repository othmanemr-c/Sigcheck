package reporter

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/othmane/sigcheck/internal/pe"
	"github.com/othmane/sigcheck/pkg/splitter"
)

func TestJSONReporterClean(t *testing.T) {
	result := &splitter.Result{
		FilePath:  "clean.exe",
		FileSize:  1024,
		Detected:  false,
		ScanCount: 1,
	}

	dir := t.TempDir()
	outPath := filepath.Join(dir, "output.json")

	r := &JSONReporter{Pretty: true, Output: outPath}
	if err := r.Report(result); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}

	var jr jsonResult
	if err := json.Unmarshal(data, &jr); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	if jr.Detected {
		t.Error("expected detected=false")
	}
	if jr.FilePath != "clean.exe" {
		t.Errorf("expected file_path='clean.exe', got %q", jr.FilePath)
	}
	if jr.FileSize != 1024 {
		t.Errorf("expected file_size=1024, got %d", jr.FileSize)
	}
	if jr.ScanCount != 1 {
		t.Errorf("expected scan_count=1, got %d", jr.ScanCount)
	}
}

func TestJSONReporterWithMatches(t *testing.T) {
	result := &splitter.Result{
		FilePath:  "malware.exe",
		FileSize:  65536,
		Detected:  true,
		ScanCount: 31,
		PEInfo: &pe.Info{
			Is64Bit:    true,
			EntryPoint: 0x1000,
			Sections: []pe.Section{
				{Name: ".text"}, {Name: ".data"},
			},
		},
		Matches: []splitter.Match{
			{
				Offset:     0x400,
				Length:     56,
				Section:    ".text",
				ThreatName: "Trojan:Win64/Test",
				Context: splitter.MatchContext{
					NearbyStrings: []string{"kernel32.dll"},
					Imports:       []string{"VirtualAlloc"},
					RVA:           0x1200,
					Description:   "Code section, CODE | EXECUTE | READ",
				},
			},
		},
	}

	dir := t.TempDir()
	outPath := filepath.Join(dir, "result.json")

	r := &JSONReporter{Pretty: true, Output: outPath}
	if err := r.Report(result); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}

	var jr jsonResult
	if err := json.Unmarshal(data, &jr); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	if !jr.Detected {
		t.Error("expected detected=true")
	}
	if jr.ScanCount != 31 {
		t.Errorf("expected scan_count=31, got %d", jr.ScanCount)
	}
	if len(jr.Matches) != 1 {
		t.Fatalf("expected 1 match, got %d", len(jr.Matches))
	}

	m := jr.Matches[0]
	if m.Offset != 0x400 {
		t.Errorf("expected offset=0x400, got 0x%X", m.Offset)
	}
	if m.OffsetHex != "0x00000400" {
		t.Errorf("expected offset_hex='0x00000400', got %q", m.OffsetHex)
	}
	if m.Length != 56 {
		t.Errorf("expected length=56, got %d", m.Length)
	}
	if m.Section != ".text" {
		t.Errorf("expected section='.text', got %q", m.Section)
	}
	if m.ThreatName != "Trojan:Win64/Test" {
		t.Errorf("expected threat='Trojan:Win64/Test', got %q", m.ThreatName)
	}
	if len(m.Strings) != 1 || m.Strings[0] != "kernel32.dll" {
		t.Errorf("unexpected nearby_strings: %v", m.Strings)
	}
	if len(m.Imports) != 1 || m.Imports[0] != "VirtualAlloc" {
		t.Errorf("unexpected nearby_imports: %v", m.Imports)
	}

	if jr.PE == nil {
		t.Fatal("expected pe info")
	}
	if !jr.PE.Is64Bit {
		t.Error("expected 64-bit PE")
	}
	if jr.PE.Sections != 2 {
		t.Errorf("expected 2 sections, got %d", jr.PE.Sections)
	}
}

func TestJSONReporterCompact(t *testing.T) {
	result := &splitter.Result{
		FilePath: "test.exe",
		FileSize: 100,
		Detected: false,
	}

	dir := t.TempDir()
	outPath := filepath.Join(dir, "compact.json")

	r := &JSONReporter{Pretty: false, Output: outPath}
	if err := r.Report(result); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}

	// Compact JSON should be a single line (no newlines except at the very end)
	lines := 0
	for _, b := range data {
		if b == '\n' {
			lines++
		}
	}
	if lines > 0 {
		t.Errorf("compact JSON should have no newlines, found %d", lines)
	}
}

func TestConsoleReporterClean(t *testing.T) {
	result := &splitter.Result{
		FilePath:  "clean.exe",
		FileSize:  512,
		Detected:  false,
		ScanCount: 1,
	}

	r := &ConsoleReporter{Verbose: false}
	// Should not panic
	err := r.Report(result)
	if err != nil {
		t.Fatal(err)
	}
}

func TestConsoleReporterDetected(t *testing.T) {
	result := &splitter.Result{
		FilePath:  "bad.exe",
		FileSize:  4096,
		Detected:  true,
		ScanCount: 15,
		PEInfo: &pe.Info{
			Is64Bit: true,
			Sections: []pe.Section{
				{Name: ".text"},
			},
		},
		Matches: []splitter.Match{
			{
				Offset:     0x1000,
				Length:     64,
				Section:    ".text",
				ThreatName: "HackTool:Win64/TestTool",
				Context: splitter.MatchContext{
					HexDump:       "00001000  CC CC CC CC",
					NearbyStrings: []string{"teststring"},
					Imports:       []string{"CreateRemoteThread"},
					RVA:           0x2000,
					Description:   "Code",
				},
			},
		},
	}

	r := &ConsoleReporter{Verbose: true}
	// Should not panic, even with verbose hex dump
	err := r.Report(result)
	if err != nil {
		t.Fatal(err)
	}
}

func TestIndent(t *testing.T) {
	input := "line1\nline2\nline3"
	result := indent(input, ">> ")
	expected := ">> line1\n>> line2\n>> line3"
	if result != expected {
		t.Errorf("got %q, want %q", result, expected)
	}
}

func TestIndentEmpty(t *testing.T) {
	input := "line1\n\nline3"
	result := indent(input, "  ")
	// Empty lines should not be indented
	if result != "  line1\n\n  line3" {
		t.Errorf("got %q", result)
	}
}
