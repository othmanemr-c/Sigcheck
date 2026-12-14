package ui

import (
	"bytes"
	"strings"
	"testing"
)

func TestColorize(t *testing.T) {
	result := Colorize(Red, "hello")
	if !strings.HasPrefix(result, Red) {
		t.Error("should start with Red escape")
	}
	if !strings.HasSuffix(result, Reset) {
		t.Error("should end with Reset")
	}
	if !strings.Contains(result, "hello") {
		t.Error("should contain the text")
	}
}

func TestBanner(t *testing.T) {
	banner := Banner()
	if banner == "" {
		t.Error("banner should not be empty")
	}
	if !strings.Contains(banner, "Sig") {
		t.Error("banner should contain Sig")
	}
	if !strings.Contains(banner, "v1.0.0") {
		t.Error("banner should contain version")
	}
}

func TestSectionHeader(t *testing.T) {
	header := SectionHeader("RESULTS")
	if !strings.Contains(header, "RESULTS") {
		t.Error("section header should contain title")
	}
	if !strings.Contains(header, "┌") || !strings.Contains(header, "┘") {
		t.Error("section header should have box-drawing characters")
	}
}

func TestStatusLine(t *testing.T) {
	line := StatusLine("Target", "/tmp/test.exe")
	if !strings.Contains(line, "Target:") {
		t.Error("status line should contain key")
	}
	if !strings.Contains(line, "/tmp/test.exe") {
		t.Error("status line should contain value")
	}
}

func TestDetected(t *testing.T) {
	msg := Detected("Trojan:Win32/Test")
	if !strings.Contains(msg, "DETECTED") {
		t.Error("should contain DETECTED")
	}
	if !strings.Contains(msg, "Trojan:Win32/Test") {
		t.Error("should contain threat name")
	}
	if !strings.Contains(msg, BrightRed) {
		t.Error("should use red coloring")
	}
}

func TestClean(t *testing.T) {
	msg := Clean("No threats found")
	if !strings.Contains(msg, "No threats found") {
		t.Error("should contain message")
	}
	if !strings.Contains(msg, BrightGreen) {
		t.Error("should use green coloring")
	}
}

func TestWarning(t *testing.T) {
	msg := Warning("Low confidence")
	if !strings.Contains(msg, "Low confidence") {
		t.Error("should contain message")
	}
	if !strings.Contains(msg, BrightYellow) {
		t.Error("should use yellow coloring")
	}
}

func TestInfo(t *testing.T) {
	msg := Info("Scanning section .text")
	if !strings.Contains(msg, "Scanning section .text") {
		t.Error("should contain message")
	}
}

func TestError(t *testing.T) {
	msg := Error("Scan failed")
	if !strings.Contains(msg, "Scan failed") {
		t.Error("should contain message")
	}
	if !strings.Contains(msg, BrightRed) {
		t.Error("should use red coloring")
	}
}

func TestSuccess(t *testing.T) {
	msg := Success("Patch applied")
	if !strings.Contains(msg, "Patch applied") {
		t.Error("should contain message")
	}
	if !strings.Contains(msg, BrightGreen) {
		t.Error("should use green coloring")
	}
}

func TestMatchHighlight(t *testing.T) {
	line := MatchHighlight(0x1000, 56, ".text", "Trojan:Win32/Test")
	if !strings.Contains(line, "0x00001000") {
		t.Error("should contain formatted offset")
	}
	if !strings.Contains(line, "56") {
		t.Error("should contain size")
	}
	if !strings.Contains(line, ".text") {
		t.Error("should contain section")
	}
	if !strings.Contains(line, "Trojan:Win32/Test") {
		t.Error("should contain threat name")
	}
}

func TestHexDumpColored(t *testing.T) {
	input := "00000000  48 65 6C 6C  |Hell|\n00000010  6F 21       |o!|\n"
	result := HexDumpColored(input)
	// Should add Gray color to offset portion
	if !strings.Contains(result, Gray) {
		t.Error("should contain gray coloring for offsets")
	}
	// Should preserve content
	if !strings.Contains(result, "48 65 6C 6C") {
		t.Error("should preserve hex content")
	}
}

func TestTable(t *testing.T) {
	headers := []string{"Module", "Status"}
	rows := [][]string{
		{"Scanner", "OK"},
		{"Splitter", "OK"},
		{"Analyzer", "FAIL"},
	}

	result := Table(headers, rows)
	if !strings.Contains(result, "Module") {
		t.Error("should contain header")
	}
	if !strings.Contains(result, "Scanner") {
		t.Error("should contain row data")
	}
	if !strings.Contains(result, "FAIL") {
		t.Error("should contain row data")
	}
	// Should have separator line
	if !strings.Contains(result, "─") {
		t.Error("should have separator")
	}
}

func TestTableColumnWidths(t *testing.T) {
	headers := []string{"A", "B"}
	rows := [][]string{
		{"short", "x"},
		{"much longer value", "y"},
	}

	result := Table(headers, rows)
	// The longer value should be aligned
	if !strings.Contains(result, "much longer value") {
		t.Error("should contain the long value")
	}
}

func TestProgressIncrement(t *testing.T) {
	var buf bytes.Buffer
	p := NewProgress(10, "Test")
	p.out = &buf

	p.Increment()
	p.Increment()

	if p.current != 2 {
		t.Errorf("expected current=2, got %d", p.current)
	}
}

func TestProgressSetMessage(t *testing.T) {
	p := NewProgress(0, "Initial")
	p.SetMessage("Updated")
	if p.prefix != "Updated" {
		t.Errorf("expected prefix 'Updated', got %q", p.prefix)
	}
}

func TestProgressSet(t *testing.T) {
	var buf bytes.Buffer
	p := NewProgress(100, "Test")
	p.out = &buf

	p.Set(50)
	if p.current != 50 {
		t.Errorf("expected current=50, got %d", p.current)
	}
}

func TestProgressFinish(t *testing.T) {
	var buf bytes.Buffer
	p := NewProgress(10, "Test")
	p.out = &buf

	p.Finish()
	if !p.done {
		t.Error("progress should be done")
	}
	if p.current != p.total {
		t.Errorf("current should equal total after finish")
	}
}

func TestSpinnerStopIdempotent(t *testing.T) {
	s := NewSpinner("Test")
	var buf bytes.Buffer
	s.out = &buf

	s.Stop("Done")
	s.Stop("Done again") // Should not panic

	if !s.stopped {
		t.Error("spinner should be stopped")
	}
}

func TestSpinnerStopError(t *testing.T) {
	s := NewSpinner("Test")
	var buf bytes.Buffer
	s.out = &buf

	s.StopError("Failed")
	output := buf.String()
	if !strings.Contains(output, "Failed") {
		t.Error("should contain error message")
	}
}

func TestSpinnerUpdateMessage(t *testing.T) {
	s := NewSpinner("Initial")
	s.UpdateMessage("Updated")
	if s.message != "Updated" {
		t.Errorf("expected 'Updated', got %q", s.message)
	}
}
