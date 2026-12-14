package scanner

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Verdict represents the result of a single scan
type Verdict struct {
	Detected   bool
	ThreatName string
	Engine     string
	Duration   time.Duration
}

// Scanner interface — allows swapping engines (Defender, AMSI, cloud, etc.)
type Scanner interface {
	Name() string
	Scan(ctx context.Context, filePath string) (*Verdict, error)
	IsAvailable() bool
	EngineVersion() string
	SignatureVersion() string
}

// =============================================================================
// DefenderScanner — uses MpCmdRun.exe for static file scanning
// =============================================================================

type DefenderScanner struct {
	mpCmdRunPath string
}

func NewDefenderScanner() *DefenderScanner {
	// Search for MpCmdRun.exe in known locations
	paths := []string{
		filepath.Join(os.Getenv("ProgramFiles"), "Windows Defender", "MpCmdRun.exe"),
		filepath.Join(os.Getenv("ProgramW6432"), "Windows Defender", "MpCmdRun.exe"),
	}

	// Also check the platform-specific versioned path
	defenderRoot := filepath.Join(os.Getenv("ProgramData"), "Microsoft", "Windows Defender", "Platform")
	if entries, err := os.ReadDir(defenderRoot); err == nil {
		for i := len(entries) - 1; i >= 0; i-- {
			candidate := filepath.Join(defenderRoot, entries[i].Name(), "MpCmdRun.exe")
			paths = append([]string{candidate}, paths...)
		}
	}

	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return &DefenderScanner{mpCmdRunPath: p}
		}
	}
	return &DefenderScanner{}
}

func (d *DefenderScanner) Name() string { return "defender-static" }

func (d *DefenderScanner) IsAvailable() bool {
	return d.mpCmdRunPath != ""
}

func (d *DefenderScanner) Scan(ctx context.Context, filePath string) (*Verdict, error) {
	if !d.IsAvailable() {
		return nil, fmt.Errorf("MpCmdRun.exe not found")
	}

	start := time.Now()

	// -Scan -ScanType 3 = custom scan on specific file
	// -DisableRemediation = don't quarantine, just report
	cmd := exec.CommandContext(ctx, d.mpCmdRunPath,
		"-Scan", "-ScanType", "3",
		"-File", filePath,
		"-DisableRemediation",
	)

	output, err := cmd.CombinedOutput()
	duration := time.Since(start)
	outStr := string(output)

	verdict := &Verdict{
		Engine:   "defender-static",
		Duration: duration,
	}

	// MpCmdRun exit code 2 = threat found
	if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 2 {
		verdict.Detected = true
		verdict.ThreatName = extractThreatName(outStr)
		return verdict, nil
	}

	// Exit code 0 = clean
	if err == nil {
		verdict.Detected = false
		return verdict, nil
	}

	return verdict, fmt.Errorf("scan error: %v -- output: %s", err, outStr)
}

func (d *DefenderScanner) EngineVersion() string {
	if !d.IsAvailable() {
		return "N/A"
	}
	cmd := exec.Command(d.mpCmdRunPath, "-SignatureUpdate", "-h")
	out, _ := cmd.CombinedOutput()
	// Parse engine version from output
	return parseVersion(string(out), "Engine Version")
}

func (d *DefenderScanner) SignatureVersion() string {
	if !d.IsAvailable() {
		return "N/A"
	}
	cmd := exec.Command("powershell", "-NoProfile", "-Command",
		"(Get-MpComputerStatus).AntivirusSignatureVersion")
	out, _ := cmd.Output()
	return strings.TrimSpace(string(out))
}

// =============================================================================
// AMSIScanner — tests payloads via AMSI COM interface
// =============================================================================

type AMSIScanner struct {
	available bool
}

func NewAMSIScanner() *AMSIScanner {
	// AMSI availability is checked at runtime via Windows API
	// On non-Windows or if amsi.dll is missing, this returns false
	return &AMSIScanner{available: checkAMSIAvailable()}
}

func (a *AMSIScanner) Name() string        { return "amsi" }
func (a *AMSIScanner) IsAvailable() bool    { return a.available }
func (a *AMSIScanner) EngineVersion() string    { return "N/A" }
func (a *AMSIScanner) SignatureVersion() string { return "N/A" }

func (a *AMSIScanner) Scan(ctx context.Context, filePath string) (*Verdict, error) {
	if !a.IsAvailable() {
		return nil, fmt.Errorf("AMSI not available")
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read file: %w", err)
	}

	start := time.Now()
	detected, threatName := amsiScanBuffer(data)

	return &Verdict{
		Detected:   detected,
		ThreatName: threatName,
		Engine:     "amsi",
		Duration:   time.Since(start),
	}, nil
}

// =============================================================================
// Helpers
// =============================================================================

func extractThreatName(output string) string {
	// Parse MpCmdRun output for threat name
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Threat") && strings.Contains(line, ":") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				return strings.TrimSpace(parts[1])
			}
		}
	}
	return "Unknown"
}

func parseVersion(output, prefix string) string {
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, prefix) {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				return strings.TrimSpace(parts[1])
			}
		}
	}
	return "Unknown"
}

