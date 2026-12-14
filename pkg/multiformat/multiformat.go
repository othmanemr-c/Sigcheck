package multiformat

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/othmane/sigcheck/pkg/scanner"
)

// Format identifies the payload type
type Format int

const (
	FormatUnknown Format = iota
	FormatPE
	FormatShellcode
	FormatPowerShell
	FormatVBA
	FormatHTA
	FormatJScript
	FormatDotNet
)

func (f Format) String() string {
	names := []string{"Unknown", "PE", "Shellcode", "PowerShell", "VBA", "HTA", "JScript", ".NET"}
	if int(f) < len(names) {
		return names[f]
	}
	return "Unknown"
}

// DetectedFormat holds format detection results
type DetectedFormat struct {
	Format     Format
	Confidence float64 // 0.0-1.0
	Details    string
}

// WrapResult holds the result of wrapping a payload for scanning
type WrapResult struct {
	TempFile    string
	WrapperType string
	Cleanup     func()
}

// Detect identifies the format of a file
func Detect(filePath string) (*DetectedFormat, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}

	// PE check (MZ header)
	if len(data) >= 2 && data[0] == 'M' && data[1] == 'Z' {
		// Check for .NET
		if isDotNet(data) {
			return &DetectedFormat{Format: FormatDotNet, Confidence: 0.95, Details: ".NET managed assembly"}, nil
		}
		return &DetectedFormat{Format: FormatPE, Confidence: 0.99, Details: "Windows PE executable"}, nil
	}

	content := string(data)
	lower := strings.ToLower(content)

	// HTA check
	if strings.Contains(lower, "<hta:application") || strings.Contains(lower, "mshta") {
		return &DetectedFormat{Format: FormatHTA, Confidence: 0.95, Details: "HTML Application"}, nil
	}

	// VBA check
	if strings.Contains(lower, "sub autoopen") || strings.Contains(lower, "sub document_open") ||
		strings.Contains(lower, "sub workbook_open") || strings.Contains(lower, "private declare function") ||
		strings.Contains(lower, "createobject(\"wscript") {
		return &DetectedFormat{Format: FormatVBA, Confidence: 0.90, Details: "VBA macro code"}, nil
	}

	// PowerShell check
	if strings.Contains(lower, "invoke-expression") || strings.Contains(lower, "new-object") ||
		strings.Contains(lower, "[system.") || strings.Contains(lower, "add-type") ||
		strings.Contains(lower, "param(") || strings.Contains(lower, "$pshome") ||
		strings.HasPrefix(strings.TrimSpace(lower), "function ") ||
		strings.HasPrefix(strings.TrimSpace(lower), "$") ||
		filepath.Ext(filePath) == ".ps1" || filepath.Ext(filePath) == ".psm1" {
		return &DetectedFormat{Format: FormatPowerShell, Confidence: 0.85, Details: "PowerShell script"}, nil
	}

	// JScript check
	if strings.Contains(lower, "wscript.shell") || strings.Contains(lower, "scripting.filesystemobject") ||
		filepath.Ext(filePath) == ".js" || filepath.Ext(filePath) == ".jse" {
		return &DetectedFormat{Format: FormatJScript, Confidence: 0.80, Details: "JScript file"}, nil
	}

	// Shellcode check: high entropy binary data, no text structure
	if isLikelyShellcode(data) {
		return &DetectedFormat{Format: FormatShellcode, Confidence: 0.70, Details: "Raw shellcode (binary blob)"}, nil
	}

	// Check by extension
	switch strings.ToLower(filepath.Ext(filePath)) {
	case ".bin", ".raw", ".sc":
		return &DetectedFormat{Format: FormatShellcode, Confidence: 0.60, Details: "Shellcode (by extension)"}, nil
	case ".ps1", ".psm1", ".psd1":
		return &DetectedFormat{Format: FormatPowerShell, Confidence: 0.80, Details: "PowerShell (by extension)"}, nil
	case ".vba", ".vbs", ".bas":
		return &DetectedFormat{Format: FormatVBA, Confidence: 0.70, Details: "VBA/VBScript (by extension)"}, nil
	case ".hta":
		return &DetectedFormat{Format: FormatHTA, Confidence: 0.90, Details: "HTA (by extension)"}, nil
	case ".exe", ".dll", ".sys":
		return &DetectedFormat{Format: FormatPE, Confidence: 0.80, Details: "PE (by extension)"}, nil
	}

	return &DetectedFormat{Format: FormatUnknown, Confidence: 0.0, Details: "Unknown format"}, nil
}

// WrapForScan wraps non-PE payloads into scannable formats
func WrapForScan(ctx context.Context, filePath string, format Format, tempDir string) (*WrapResult, error) {
	switch format {
	case FormatPE, FormatDotNet:
		// Already scannable directly
		return &WrapResult{
			TempFile:    filePath,
			WrapperType: "none",
			Cleanup:     func() {},
		}, nil

	case FormatShellcode:
		return wrapShellcode(filePath, tempDir)

	case FormatPowerShell:
		return wrapPowerShell(filePath, tempDir)

	case FormatVBA:
		return wrapVBA(filePath, tempDir)

	case FormatHTA:
		return wrapHTA(filePath, tempDir)

	case FormatJScript:
		return wrapJScript(filePath, tempDir)

	default:
		// Try scanning the raw file
		return &WrapResult{
			TempFile:    filePath,
			WrapperType: "raw",
			Cleanup:     func() {},
		}, nil
	}
}

// SplitScript performs line-by-line binary search on script payloads
// to find which lines trigger detection
func SplitScript(ctx context.Context, filePath string, sc scanner.Scanner, tempDir string) ([]ScriptMatch, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}

	lines := strings.Split(string(data), "\n")
	if len(lines) == 0 {
		return nil, fmt.Errorf("empty file")
	}

	// First, check if the full file triggers
	fullVerdict, err := sc.Scan(ctx, filePath)
	if err != nil || !fullVerdict.Detected {
		return nil, nil // Clean or error
	}

	// Binary search on line ranges
	return binarySearchLines(ctx, lines, sc, tempDir, fullVerdict.ThreatName), nil
}

// ScriptMatch identifies which lines in a script trigger detection
type ScriptMatch struct {
	StartLine  int
	EndLine    int
	Content    string
	ThreatName string
}

// ─── Wrappers ────────────────────────────────────────────────────────────────

func wrapShellcode(filePath, tempDir string) (*WrapResult, error) {
	shellcode, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}

	// Wrap shellcode in a minimal PE that Defender can scan
	// Method 1: Create a C source that embeds the shellcode, then produce a .bin
	// Method 2: Embed as a resource-like block in known bad patterns
	// We'll use method 2: create a file with the shellcode in a format Defender checks

	// Also create a base64-encoded version for AMSI testing
	b64 := base64.StdEncoding.EncodeToString(shellcode)

	// Create a PowerShell wrapper that references the shellcode (for AMSI scan)
	ps1Content := fmt.Sprintf(`# SigCheck shellcode wrapper for AMSI scanning
$buf = [System.Convert]::FromBase64String('%s')
[System.Runtime.InteropServices.Marshal]::Copy($buf, 0, [IntPtr]::Zero, $buf.Length)
`, b64)

	tmpFile := filepath.Join(tempDir, "sc-wrap.ps1")
	if err := os.WriteFile(tmpFile, []byte(ps1Content), 0644); err != nil {
		return nil, err
	}

	// Also create a raw binary with known patterns for static scan
	rawFile := filepath.Join(tempDir, "sc-raw.bin")
	// Prepend with common shellcode markers that Defender checks
	var buf bytes.Buffer
	buf.Write([]byte{0xFC, 0x48, 0x83, 0xE4, 0xF0}) // common x64 shellcode prologue
	buf.Write(shellcode)
	os.WriteFile(rawFile, buf.Bytes(), 0644)

	return &WrapResult{
		TempFile:    tmpFile,
		WrapperType: "shellcode-ps1-wrapper",
		Cleanup: func() {
			os.Remove(tmpFile)
			os.Remove(rawFile)
		},
	}, nil
}

func wrapPowerShell(filePath, tempDir string) (*WrapResult, error) {
	// PowerShell files are directly scannable by Defender
	// But for AMSI, we need to scan the content as a buffer
	return &WrapResult{
		TempFile:    filePath,
		WrapperType: "powershell-direct",
		Cleanup:     func() {},
	}, nil
}

func wrapVBA(filePath, tempDir string) (*WrapResult, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}

	// Wrap VBA in a minimal HTA that Defender scans for macro patterns
	htaContent := fmt.Sprintf(`<html>
<head>
<HTA:APPLICATION ID="SigCheckVBAWrapper" />
<script language="VBScript">
%s
</script>
</head>
<body></body>
</html>`, string(data))

	tmpFile := filepath.Join(tempDir, "vba-wrap.hta")
	if err := os.WriteFile(tmpFile, []byte(htaContent), 0644); err != nil {
		return nil, err
	}

	return &WrapResult{
		TempFile:    tmpFile,
		WrapperType: "vba-hta-wrapper",
		Cleanup:     func() { os.Remove(tmpFile) },
	}, nil
}

func wrapHTA(filePath, tempDir string) (*WrapResult, error) {
	// HTA files are directly scannable
	return &WrapResult{
		TempFile:    filePath,
		WrapperType: "hta-direct",
		Cleanup:     func() {},
	}, nil
}

func wrapJScript(filePath, tempDir string) (*WrapResult, error) {
	// JScript files are directly scannable
	return &WrapResult{
		TempFile:    filePath,
		WrapperType: "jscript-direct",
		Cleanup:     func() {},
	}, nil
}

// ─── Line-level binary search for scripts ────────────────────────────────────

func binarySearchLines(ctx context.Context, lines []string, sc scanner.Scanner, tempDir, threat string) []ScriptMatch {
	var matches []ScriptMatch

	// Split the file in half and test each half
	var search func(start, end int)
	search = func(start, end int) {
		if start >= end {
			return
		}

		// Write these lines to a temp file and scan
		content := strings.Join(lines[start:end], "\n")
		tmpFile := filepath.Join(tempDir, fmt.Sprintf("lines-%d-%d.tmp", start, end))
		os.WriteFile(tmpFile, []byte(content), 0644)
		defer os.Remove(tmpFile)

		verdict, err := sc.Scan(ctx, tmpFile)
		if err != nil || !verdict.Detected {
			return // This range is clean
		}

		// If we're down to 1-3 lines, record the match
		if end-start <= 3 {
			matches = append(matches, ScriptMatch{
				StartLine:  start + 1, // 1-indexed
				EndLine:    end,
				Content:    truncate(content, 200),
				ThreatName: verdict.ThreatName,
			})
			return
		}

		// Split in half and recurse
		mid := (start + end) / 2
		search(start, mid)
		search(mid, end)

		// Also check if the signature spans the split point
		if mid-2 >= start && mid+2 <= end {
			search(mid-2, mid+2)
		}
	}

	search(0, len(lines))
	return deduplicateMatches(matches)
}

func deduplicateMatches(matches []ScriptMatch) []ScriptMatch {
	if len(matches) <= 1 {
		return matches
	}

	var result []ScriptMatch
	seen := make(map[string]bool)
	for _, m := range matches {
		key := fmt.Sprintf("%d-%d", m.StartLine, m.EndLine)
		if !seen[key] {
			seen[key] = true
			result = append(result, m)
		}
	}
	return result
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

func isDotNet(data []byte) bool {
	if len(data) < 64 {
		return false
	}
	peOffset := int(data[0x3C]) | int(data[0x3D])<<8 | int(data[0x3E])<<16 | int(data[0x3F])<<24
	if peOffset+4 > len(data) || data[peOffset] != 'P' || data[peOffset+1] != 'E' {
		return false
	}

	coffOffset := peOffset + 4
	optionalOffset := coffOffset + 20
	if optionalOffset+2 > len(data) {
		return false
	}
	magic := int(data[optionalOffset]) | int(data[optionalOffset+1])<<8

	var clrDirOffset int
	switch magic {
	case 0x10B: // PE32
		clrDirOffset = optionalOffset + 96 + 14*8
	case 0x20B: // PE32+
		clrDirOffset = optionalOffset + 112 + 14*8
	default:
		return false
	}

	if clrDirOffset+8 > len(data) {
		return false
	}

	clrRVA := int(data[clrDirOffset]) | int(data[clrDirOffset+1])<<8 |
		int(data[clrDirOffset+2])<<16 | int(data[clrDirOffset+3])<<24
	return clrRVA != 0
}

func isLikelyShellcode(data []byte) bool {
	if len(data) < 16 || len(data) > 1024*1024 { // 1MB max for shellcode
		return false
	}

	// Check for high entropy (non-text binary)
	var printable, zeroes int
	for _, b := range data {
		if b >= 0x20 && b < 0x7F {
			printable++
		}
		if b == 0 {
			zeroes++
		}
	}

	printableRatio := float64(printable) / float64(len(data))
	zeroRatio := float64(zeroes) / float64(len(data))

	// Shellcode: not mostly text, not mostly zeroes
	if printableRatio > 0.80 || zeroRatio > 0.50 {
		return false
	}

	// Common shellcode prologue patterns
	if data[0] == 0xFC || // CLD
		(data[0] == 0x48 && data[1] == 0x31) || // XOR reg, reg (x64)
		(data[0] == 0x31 && data[1] == 0xC0) || // XOR EAX, EAX
		(data[0] == 0xEB) || // JMP short
		(data[0] == 0xE8) || // CALL
		(data[0] == 0x55 && data[1] == 0x89 && data[2] == 0xE5) { // PUSH EBP; MOV EBP, ESP
		return true
	}

	return printableRatio < 0.40 // less than 40% printable = likely binary
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}

// Keep hex import to avoid unused warning
var _ = hex.Dump
