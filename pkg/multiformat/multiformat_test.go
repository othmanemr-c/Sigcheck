package multiformat

import (
	"os"
	"path/filepath"
	"testing"
)

// writeTempFile creates a temp file with given content and returns its path
func writeTempFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDetectPE(t *testing.T) {
	dir := t.TempDir()
	// Minimal MZ header (no .NET)
	data := make([]byte, 256)
	data[0] = 'M'
	data[1] = 'Z'
	// PE offset at 0x3C pointing to 0x40
	data[0x3C] = 0x40
	// PE signature at 0x40
	data[0x40] = 'P'
	data[0x41] = 'E'
	// COFF header: magic = 0x14C (i386)
	data[0x44+16] = 0 // SizeOfOptionalHeader low byte
	// Optional header magic PE32 at offset 0x58
	data[0x58] = 0x0B
	data[0x58+1] = 0x01
	// No CLR directory → not .NET

	path := writeTempFile(t, dir, "test.exe", data)
	result, err := Detect(path)
	if err != nil {
		t.Fatal(err)
	}
	if result.Format != FormatPE {
		t.Errorf("expected PE, got %v", result.Format)
	}
	if result.Confidence < 0.9 {
		t.Errorf("expected high confidence, got %.2f", result.Confidence)
	}
}

func TestDetectPowerShell(t *testing.T) {
	dir := t.TempDir()
	tests := []struct {
		name    string
		file    string
		content string
	}{
		{"invoke-expression", "test.txt", "Invoke-Expression $payload"},
		{"new-object", "test.txt", "$client = New-Object System.Net.WebClient"},
		{"system-ref", "test.txt", "[System.IO.File]::ReadAllText('c:\\test.txt')"},
		{"add-type", "test.txt", "Add-Type -TypeDefinition $code"},
		{"ps1-extension", "script.ps1", "Write-Host 'hello'"},
		{"param", "test.txt", "param(\n  [string]$Target\n)"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeTempFile(t, dir, tt.file, []byte(tt.content))
			result, err := Detect(path)
			if err != nil {
				t.Fatal(err)
			}
			if result.Format != FormatPowerShell {
				t.Errorf("expected PowerShell, got %v (%s)", result.Format, result.Details)
			}
		})
	}
}

func TestDetectVBA(t *testing.T) {
	dir := t.TempDir()
	tests := []struct {
		name    string
		content string
	}{
		{"autoopen", "Sub AutoOpen()\n  MsgBox \"hello\"\nEnd Sub"},
		{"document_open", "Sub Document_Open()\n  Shell \"cmd\"\nEnd Sub"},
		{"workbook_open", "Sub Workbook_Open()\n  Dim x\nEnd Sub"},
		{"declare_function", "Private Declare Function URLDownloadToFile Lib \"urlmon\""},
		{"createobject", "Set obj = CreateObject(\"WScript.Shell\")"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeTempFile(t, dir, "macro.txt", []byte(tt.content))
			result, err := Detect(path)
			if err != nil {
				t.Fatal(err)
			}
			if result.Format != FormatVBA {
				t.Errorf("expected VBA, got %v (%s)", result.Format, result.Details)
			}
		})
	}
}

func TestDetectHTA(t *testing.T) {
	dir := t.TempDir()
	content := `<html>
<head><HTA:APPLICATION ID="test" /></head>
<body><script>var x = 1;</script></body>
</html>`
	path := writeTempFile(t, dir, "test.txt", []byte(content))
	result, err := Detect(path)
	if err != nil {
		t.Fatal(err)
	}
	if result.Format != FormatHTA {
		t.Errorf("expected HTA, got %v", result.Format)
	}
}

func TestDetectJScript(t *testing.T) {
	dir := t.TempDir()
	content := `var shell = new ActiveXObject("WScript.Shell");
shell.Run("cmd /c whoami");`
	path := writeTempFile(t, dir, "test.txt", []byte(content))
	result, err := Detect(path)
	if err != nil {
		t.Fatal(err)
	}
	if result.Format != FormatJScript {
		t.Errorf("expected JScript, got %v", result.Format)
	}
}

func TestDetectShellcode(t *testing.T) {
	dir := t.TempDir()
	// Binary blob starting with CLD (0xFC) + non-printable bytes
	data := []byte{0xFC, 0x48, 0x83, 0xE4, 0xF0, 0xE8, 0xCC, 0x00, 0x00, 0x00,
		0x41, 0x51, 0x41, 0x50, 0x52, 0x51, 0x56, 0x48, 0x31, 0xD2,
		0x65, 0x48, 0x8B, 0x52, 0x60, 0x48, 0x8B, 0x52, 0x18, 0x48,
		0x8B, 0x52, 0x20}
	path := writeTempFile(t, dir, "payload.bin", data)
	result, err := Detect(path)
	if err != nil {
		t.Fatal(err)
	}
	if result.Format != FormatShellcode {
		t.Errorf("expected Shellcode, got %v (%s)", result.Format, result.Details)
	}
}

func TestDetectByExtension(t *testing.T) {
	dir := t.TempDir()
	tests := []struct {
		ext      string
		expected Format
	}{
		{".bin", FormatShellcode},
		{".raw", FormatShellcode},
		{".sc", FormatShellcode},
		{".ps1", FormatPowerShell},
		{".vbs", FormatVBA},
		{".hta", FormatHTA},
		{".exe", FormatPE},
	}

	for _, tt := range tests {
		t.Run(tt.ext, func(t *testing.T) {
			// Write a file that won't match content heuristics
			path := writeTempFile(t, dir, "test"+tt.ext, []byte("some neutral content"))
			result, err := Detect(path)
			if err != nil {
				t.Fatal(err)
			}
			if result.Format != tt.expected {
				t.Errorf("expected %v, got %v (%s)", tt.expected, result.Format, result.Details)
			}
		})
	}
}

func TestDetectUnknown(t *testing.T) {
	dir := t.TempDir()
	path := writeTempFile(t, dir, "mystery.xyz", []byte("just some random text nothing special"))
	result, err := Detect(path)
	if err != nil {
		t.Fatal(err)
	}
	if result.Format != FormatUnknown {
		t.Errorf("expected Unknown, got %v", result.Format)
	}
}

func TestFormatString(t *testing.T) {
	tests := []struct {
		format   Format
		expected string
	}{
		{FormatUnknown, "Unknown"},
		{FormatPE, "PE"},
		{FormatShellcode, "Shellcode"},
		{FormatPowerShell, "PowerShell"},
		{FormatVBA, "VBA"},
		{FormatHTA, "HTA"},
		{FormatJScript, "JScript"},
		{FormatDotNet, ".NET"},
	}

	for _, tt := range tests {
		if tt.format.String() != tt.expected {
			t.Errorf("Format(%d).String() = %q, want %q", tt.format, tt.format.String(), tt.expected)
		}
	}
}

func TestIsLikelyShellcode(t *testing.T) {
	tests := []struct {
		name     string
		data     []byte
		expected bool
	}{
		{
			name: "CLD prologue",
			data: func() []byte {
				// Pad with non-zero, non-printable bytes so printableRatio < 0.40 and zeroRatio < 0.50
				d := make([]byte, 55)
				d[0] = 0xFC
				d[1] = 0x48
				d[2] = 0x83
				d[3] = 0xE4
				d[4] = 0xF0
				for i := 5; i < len(d); i++ {
					d[i] = byte(0x80 + (i % 0x40)) // non-printable, non-zero
				}
				return d
			}(),
			expected: true,
		},
		{
			name: "XOR EAX,EAX prologue",
			data: func() []byte {
				d := make([]byte, 55)
				d[0] = 0x31
				d[1] = 0xC0
				d[2] = 0x50
				d[3] = 0x68
				for i := 4; i < len(d); i++ {
					d[i] = byte(0x90 + (i % 0x30))
				}
				return d
			}(),
			expected: true,
		},
		{
			name:     "text file",
			data:     []byte("This is just normal English text with some words and punctuation."),
			expected: false,
		},
		{
			name:     "too small",
			data:     []byte{0xFC, 0x48},
			expected: false,
		},
		{
			name:     "mostly zeros",
			data:     make([]byte, 100),
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isLikelyShellcode(tt.data)
			if result != tt.expected {
				t.Errorf("got %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestTruncate(t *testing.T) {
	tests := []struct {
		input    string
		maxLen   int
		expected string
	}{
		{"short", 10, "short"},
		{"hello world foo bar", 10, "hello w..."},
		{"exact1", 6, "exact1"},
	}

	for _, tt := range tests {
		result := truncate(tt.input, tt.maxLen)
		if result != tt.expected {
			t.Errorf("truncate(%q, %d) = %q, want %q", tt.input, tt.maxLen, result, tt.expected)
		}
	}
}
