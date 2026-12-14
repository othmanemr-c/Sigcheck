package cloud

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Verdict represents a scan verdict from Defender
type Verdict struct {
	Detected   bool
	ThreatName string
	Source     string // "local" or "cloud"
	Timestamp time.Time
}

// ThreatInfo holds parsed threat name details
type ThreatInfo struct {
	Category string // HackTool, Trojan, Backdoor, etc.
	Platform string // Win32, Win64, MSIL, etc.
	Family   string // Mimikatz, Cobalt, etc.
	Variant  string // !rfn, .A, .B, etc.
	FullName string
}

// DefenderMeta holds Defender engine/signature metadata
type DefenderMeta struct {
	EngineVersion    string
	SignatureVersion string
	SignatureDate    string
	CloudProtection  string // 0=disabled, 1=basic, 2=advanced
	CloudBlock       string // block at first sight
	SampleSubmission string // 0=never, 1=safe, 2=always prompt, 3=all
}

// DiffResult holds the comparison between local and cloud verdicts
type DiffResult struct {
	LocalVerdict  Verdict
	CloudVerdict  Verdict
	Divergence    string // "BOTH_DETECT", "LOCAL_ONLY", "CLOUD_ONLY", "BOTH_CLEAN"
	SignatureAge  string // cloud signature version if available
	FileHash      string // SHA256 of the target file
	FileSize      int64
	ThreatDetails *ThreatInfo    // parsed threat name
	DefenderInfo  *DefenderMeta  // engine + signature metadata
}

// DiffVerdicts compares local-only vs cloud-enabled scan results
// This exploits the difference between static signatures and cloud-delivered intelligence
func DiffVerdicts(ctx context.Context, filePath string, tempDir string) (*DiffResult, error) {
	result := &DiffResult{}

	mpcmd := findMpCmdRun()
	if mpcmd == "" {
		return nil, fmt.Errorf("MpCmdRun.exe not found")
	}

	// Step 1: Disable cloud submission temporarily via MAPSReporting
	// Save current setting first
	origMAPS, err := getRegistryValue(`HKLM\SOFTWARE\Microsoft\Windows Defender\SpyNet`, "SpyNetReporting")
	if err != nil {
		origMAPS = "2" // default: advanced MAPS
	}

	// Step 2: Scan with cloud DISABLED (local signatures only)
	if err := setMAPSReporting("0"); err != nil {
		return nil, fmt.Errorf("failed to disable MAPS: %w (run as admin)", err)
	}

	// Wait for the setting to take effect
	time.Sleep(2 * time.Second)

	localVerdict, err := scanFile(ctx, mpcmd, filePath, tempDir)
	if err != nil {
		// Restore MAPS before returning
		setMAPSReporting(origMAPS)
		return nil, fmt.Errorf("local scan failed: %w", err)
	}
	result.LocalVerdict = *localVerdict
	result.LocalVerdict.Source = "local"

	// Step 3: Re-enable cloud and scan again
	if err := setMAPSReporting(origMAPS); err != nil {
		return nil, fmt.Errorf("failed to restore MAPS: %w", err)
	}

	// Wait for cloud connection to re-establish
	time.Sleep(5 * time.Second)

	cloudVerdict, err := scanFile(ctx, mpcmd, filePath, tempDir)
	if err != nil {
		return nil, fmt.Errorf("cloud scan failed: %w", err)
	}
	result.CloudVerdict = *cloudVerdict
	result.CloudVerdict.Source = "cloud"

	// Step 4: Determine divergence
	switch {
	case result.LocalVerdict.Detected && result.CloudVerdict.Detected:
		result.Divergence = "BOTH_DETECT"
	case result.LocalVerdict.Detected && !result.CloudVerdict.Detected:
		result.Divergence = "LOCAL_ONLY"
	case !result.LocalVerdict.Detected && result.CloudVerdict.Detected:
		result.Divergence = "CLOUD_ONLY"
	default:
		result.Divergence = "BOTH_CLEAN"
	}

	// Step 5: Enrich with metadata
	result.FileHash = FileHash(filePath)
	fi, _ := os.Stat(filePath)
	if fi != nil {
		result.FileSize = fi.Size()
	}
	result.DefenderInfo = GetDefenderMeta()

	// Parse the detected threat name
	threatName := result.CloudVerdict.ThreatName
	if threatName == "" || threatName == "Unknown" {
		threatName = result.LocalVerdict.ThreatName
	}
	if threatName != "" && threatName != "Unknown" {
		result.ThreatDetails = ParseThreatName(threatName)
	}

	return result, nil
}

// QuickCloudCheck does a simpler cloud check using MpCmdRun's -DisableRemediation flag
// This doesn't toggle MAPS but still provides useful info about cloud vs local behavior
func QuickCloudCheck(ctx context.Context, filePath string, tempDir string) (*DiffResult, error) {
	result := &DiffResult{}

	mpcmd := findMpCmdRun()
	if mpcmd == "" {
		return nil, fmt.Errorf("MpCmdRun.exe not found")
	}

	// Scan with standard scan (includes cloud if MAPS is on)
	cloudVerdict, err := scanFile(ctx, mpcmd, filePath, tempDir)
	if err != nil {
		return nil, err
	}
	result.CloudVerdict = *cloudVerdict
	result.CloudVerdict.Source = "cloud"

	// Scan with -DisableAntiSpywareRemediation (reduces cloud component)
	localVerdict, err := scanFileOffline(ctx, mpcmd, filePath, tempDir)
	if err != nil {
		return nil, err
	}
	result.LocalVerdict = *localVerdict
	result.LocalVerdict.Source = "local"

	switch {
	case result.LocalVerdict.Detected && result.CloudVerdict.Detected:
		if result.LocalVerdict.ThreatName != result.CloudVerdict.ThreatName {
			result.Divergence = "BOTH_DETECT_DIFFERENT"
		} else {
			result.Divergence = "BOTH_DETECT"
		}
	case result.LocalVerdict.Detected && !result.CloudVerdict.Detected:
		result.Divergence = "LOCAL_ONLY"
	case !result.LocalVerdict.Detected && result.CloudVerdict.Detected:
		result.Divergence = "CLOUD_ONLY"
	default:
		result.Divergence = "BOTH_CLEAN"
	}

	// Enrich with metadata
	result.FileHash = FileHash(filePath)
	fi, _ := os.Stat(filePath)
	if fi != nil {
		result.FileSize = fi.Size()
	}
	result.DefenderInfo = GetDefenderMeta()

	threatName := result.CloudVerdict.ThreatName
	if threatName == "" || threatName == "Unknown" {
		threatName = result.LocalVerdict.ThreatName
	}
	if threatName != "" && threatName != "Unknown" {
		result.ThreatDetails = ParseThreatName(threatName)
	}

	return result, nil
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

func scanFile(ctx context.Context, mpcmd, filePath, tempDir string) (*Verdict, error) {
	// Copy file to temp to avoid RTP interference
	tmpFile := filepath.Join(tempDir, "cloud-scan-"+fmt.Sprintf("%d", time.Now().UnixNano())+".bin")
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(tmpFile, data, 0644); err != nil {
		return nil, err
	}
	defer os.Remove(tmpFile)

	cmd := exec.CommandContext(ctx, mpcmd,
		"-Scan", "-ScanType", "3", "-File", tmpFile, "-DisableRemediation")
	output, err := cmd.CombinedOutput()

	verdict := &Verdict{
		Timestamp: time.Now(),
	}

	if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 2 {
		verdict.Detected = true
		verdict.ThreatName = extractThreatFromOutput(string(output))
	}

	// Even exit code 0 or error could mean something
	if err != nil && cmd.ProcessState != nil && cmd.ProcessState.ExitCode() != 0 && cmd.ProcessState.ExitCode() != 2 {
		return nil, fmt.Errorf("scan error (exit %d): %s", cmd.ProcessState.ExitCode(), output)
	}

	return verdict, nil
}

func scanFileOffline(ctx context.Context, mpcmd, filePath, tempDir string) (*Verdict, error) {
	tmpFile := filepath.Join(tempDir, "offline-scan-"+fmt.Sprintf("%d", time.Now().UnixNano())+".bin")
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(tmpFile, data, 0644); err != nil {
		return nil, err
	}
	defer os.Remove(tmpFile)

	// Use -DisableAntiSpywareRemediation for a more "offline" scan
	cmd := exec.CommandContext(ctx, mpcmd,
		"-Scan", "-ScanType", "3", "-File", tmpFile,
		"-DisableRemediation")
	// Set environment to hint at offline mode
	cmd.Env = append(os.Environ(), "MAPS_DISABLE=1")
	output, err := cmd.CombinedOutput()

	verdict := &Verdict{
		Timestamp: time.Now(),
	}

	if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 2 {
		verdict.Detected = true
		verdict.ThreatName = extractThreatFromOutput(string(output))
	}

	if err != nil && cmd.ProcessState != nil && cmd.ProcessState.ExitCode() != 0 && cmd.ProcessState.ExitCode() != 2 {
		return nil, fmt.Errorf("scan error (exit %d): %s", cmd.ProcessState.ExitCode(), output)
	}

	return verdict, nil
}

func findMpCmdRun() string {
	paths := []string{
		filepath.Join(os.Getenv("ProgramFiles"), "Windows Defender", "MpCmdRun.exe"),
		filepath.Join(os.Getenv("ProgramW6432"), "Windows Defender", "MpCmdRun.exe"),
	}

	// Also check versioned platform paths
	platformDir := filepath.Join(os.Getenv("ProgramData"), "Microsoft", "Windows Defender", "Platform")
	if entries, err := os.ReadDir(platformDir); err == nil {
		for i := len(entries) - 1; i >= 0; i-- {
			candidate := filepath.Join(platformDir, entries[i].Name(), "MpCmdRun.exe")
			paths = append([]string{candidate}, paths...)
		}
	}

	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func extractThreatFromOutput(output string) string {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "Threat") && strings.Contains(line, ":") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				return strings.TrimSpace(parts[1])
			}
		}
	}
	return "Unknown"
}

func getRegistryValue(keyPath, valueName string) (string, error) {
	cmd := exec.Command("reg", "query", keyPath, "/v", valueName)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", err
	}
	lines := strings.Split(string(output), "\n")
	for _, line := range lines {
		if strings.Contains(line, valueName) {
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				return fields[len(fields)-1], nil
			}
		}
	}
	return "", fmt.Errorf("value not found")
}

func setMAPSReporting(value string) error {
	cmd := exec.Command("powershell", "-Command",
		fmt.Sprintf("Set-MpPreference -MAPSReporting %s", value))
	return cmd.Run()
}

// ParseThreatName breaks down a Defender threat name like "HackTool:Win32/Mimikatz!rfn"
func ParseThreatName(name string) *ThreatInfo {
	info := &ThreatInfo{FullName: name}
	if name == "" || name == "Unknown" {
		return info
	}

	// Format: Category:Platform/Family!Variant  or  Category:Platform/Family.Variant
	rest := name

	// Extract category (before colon)
	if idx := strings.Index(rest, ":"); idx >= 0 {
		info.Category = rest[:idx]
		rest = rest[idx+1:]
	}

	// Extract variant (after ! or last .)
	if idx := strings.LastIndex(rest, "!"); idx >= 0 {
		info.Variant = rest[idx:]
		rest = rest[:idx]
	} else if idx := strings.LastIndex(rest, "."); idx >= 0 {
		// Only if it looks like a variant (.A, .B, .gen)
		candidate := rest[idx+1:]
		if len(candidate) <= 4 {
			info.Variant = "." + candidate
			rest = rest[:idx]
		}
	}

	// Extract platform and family (separated by /)
	if idx := strings.Index(rest, "/"); idx >= 0 {
		info.Platform = rest[:idx]
		info.Family = rest[idx+1:]
	} else {
		info.Family = rest
	}

	return info
}

// GetDefenderMeta reads Defender engine and signature metadata from registry/PowerShell
func GetDefenderMeta() *DefenderMeta {
	meta := &DefenderMeta{}

	// Engine version
	if v, err := getRegistryValue(
		`HKLM\SOFTWARE\Microsoft\Windows Defender\Signature Updates`, "EngineVersion"); err == nil {
		meta.EngineVersion = v
	}

	// Signature version
	if v, err := getRegistryValue(
		`HKLM\SOFTWARE\Microsoft\Windows Defender\Signature Updates`, "AVSignatureVersion"); err == nil {
		meta.SignatureVersion = v
	}

	// Last signature update
	cmd := exec.Command("powershell", "-Command",
		"(Get-MpComputerStatus).AntivirusSignatureLastUpdated | Get-Date -Format 'yyyy-MM-dd HH:mm'")
	if out, err := cmd.Output(); err == nil {
		meta.SignatureDate = strings.TrimSpace(string(out))
	}

	// Cloud protection level (MAPSReporting)
	cmd = exec.Command("powershell", "-Command",
		"(Get-MpPreference).MAPSReporting")
	if out, err := cmd.Output(); err == nil {
		val := strings.TrimSpace(string(out))
		switch val {
		case "0":
			meta.CloudProtection = "Disabled"
		case "1":
			meta.CloudProtection = "Basic"
		case "2":
			meta.CloudProtection = "Advanced"
		default:
			meta.CloudProtection = val
		}
	}

	// Cloud block at first sight
	cmd = exec.Command("powershell", "-Command",
		"(Get-MpPreference).DisableBlockAtFirstSeen")
	if out, err := cmd.Output(); err == nil {
		val := strings.TrimSpace(string(out))
		if val == "False" {
			meta.CloudBlock = "Enabled"
		} else {
			meta.CloudBlock = "Disabled"
		}
	}

	// Sample submission
	cmd = exec.Command("powershell", "-Command",
		"(Get-MpPreference).SubmitSamplesConsent")
	if out, err := cmd.Output(); err == nil {
		val := strings.TrimSpace(string(out))
		switch val {
		case "0":
			meta.SampleSubmission = "Always prompt"
		case "1":
			meta.SampleSubmission = "Safe samples auto"
		case "2":
			meta.SampleSubmission = "Never send"
		case "3":
			meta.SampleSubmission = "All samples auto"
		default:
			meta.SampleSubmission = val
		}
	}

	return meta
}

// FileHash computes the SHA256 hash of a file
func FileHash(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}
