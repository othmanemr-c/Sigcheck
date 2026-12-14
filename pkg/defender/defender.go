package defender

import (
	"fmt"
	"os/exec"
	"strings"
)

// Config holds the full Defender configuration state
type Config struct {
	RealTimeProtection   bool
	BehaviorMonitoring   bool
	IOAVProtection       bool   // Internet/Outlook attachment scanning
	CloudProtection      bool
	CloudBlockLevel      string // Default, Moderate, High, HighPlus, ZeroTolerance
	MAPSReporting        string // 0=Disabled, 1=Basic, 2=Advanced
	SubmitSamplesConsent string // 0=AlwaysPrompt, 1=SendSafe, 2=NeverSend, 3=SendAll
	TamperProtection     bool
	PUAProtection        string // Disabled, Enabled, AuditMode
	ASRRules             []ASRRule
	ExclusionPaths       []string
	ExclusionProcesses   []string
	ExclusionExtensions  []string
	EngineVersion        string
	SignatureVersion     string
	ProductVersion       string
	AMSIProviders        []string
	ControlledFolders    bool
	NetworkProtection    string // Disabled, Enabled, AuditMode
}

// ASRRule represents an Attack Surface Reduction rule
type ASRRule struct {
	ID     string
	Name   string
	Action string // Disabled, Block, Audit, Warn
}

// Known ASR rule GUIDs and their descriptions
var asrRuleNames = map[string]string{
	"d4f940ab-401b-4efc-aadc-ad5f3c50688a": "Block all Office applications from creating child processes",
	"5beb7efe-fd9a-4556-801d-275e5ffc04cc": "Block execution of potentially obfuscated scripts",
	"92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b": "Block Win32 API calls from Office macros",
	"3b576869-a4ec-4529-8536-b80a7769e899": "Block Office applications from creating executable content",
	"75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84": "Block Office applications from injecting code into other processes",
	"d3e037e1-3eb8-44c8-a917-57927947596d": "Block JavaScript or VBScript from launching downloaded executable content",
	"be9ba2d9-53ea-4cdc-84e5-9b1eeee46550": "Block executable content from email client and webmail",
	"01443614-cd74-433a-b99e-2ecdc07bfc25": "Block executable files from running unless they meet a prevalence, age, or trusted list criterion",
	"c1db55ab-c21a-4637-bb3f-a12568109d35": "Use advanced protection against ransomware",
	"9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2": "Block credential stealing from the Windows local security authority subsystem (lsass.exe)",
	"d1e49aac-8f56-4280-b9ba-993a6d77406c": "Block process creations originating from PSExec and WMI commands",
	"b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4": "Block untrusted and unsigned processes that run from USB",
	"26190899-1602-49e8-8b27-eb1d0a1ce869": "Block Office communication application from creating child processes",
	"7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c": "Block Adobe Reader from creating child processes",
	"e6db77e5-3df2-4cf1-b95a-636979351e5b": "Block persistence through WMI event subscription",
	"56a863a9-875e-4185-98a7-b882c64b5ce5": "Block abuse of exploited vulnerable signed drivers",
}

// Audit collects the full Defender configuration
func Audit() (*Config, error) {
	cfg := &Config{}

	// Get preferences via PowerShell
	output, err := runPS("Get-MpPreference | Format-List *")
	if err != nil {
		return nil, fmt.Errorf("failed to query Defender preferences: %w", err)
	}
	parsePreferences(output, cfg)

	// Get status
	statusOutput, err := runPS("Get-MpComputerStatus | Format-List *")
	if err == nil {
		parseStatus(statusOutput, cfg)
	}

	// Get AMSI providers
	amsiOutput, err := runPS(`Get-ChildItem "HKLM:\SOFTWARE\Microsoft\AMSI\Providers" -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName }`)
	if err == nil {
		for _, line := range strings.Split(amsiOutput, "\n") {
			line = strings.TrimSpace(line)
			if line != "" && strings.HasPrefix(line, "{") {
				cfg.AMSIProviders = append(cfg.AMSIProviders, line)
			}
		}
	}

	return cfg, nil
}

// AuditSummary returns a human-readable summary of the config
func AuditSummary(cfg *Config) string {
	var sb strings.Builder

	sb.WriteString("╔══════════════════════════════════════════════════════════╗\n")
	sb.WriteString("║            MICROSOFT DEFENDER CONFIGURATION             ║\n")
	sb.WriteString("╠══════════════════════════════════════════════════════════╣\n")

	sb.WriteString(fmt.Sprintf("║ Engine Version:     %-36s ║\n", cfg.EngineVersion))
	sb.WriteString(fmt.Sprintf("║ Signature Version:  %-36s ║\n", cfg.SignatureVersion))
	sb.WriteString(fmt.Sprintf("║ Product Version:    %-36s ║\n", cfg.ProductVersion))
	sb.WriteString("╠══════════════════════════════════════════════════════════╣\n")

	sb.WriteString("║ PROTECTION STATUS                                      ║\n")
	sb.WriteString(fmt.Sprintf("║   Real-Time Protection:  %-31s ║\n", boolIcon(cfg.RealTimeProtection)))
	sb.WriteString(fmt.Sprintf("║   Behavior Monitoring:   %-31s ║\n", boolIcon(cfg.BehaviorMonitoring)))
	sb.WriteString(fmt.Sprintf("║   IOAV Protection:       %-31s ║\n", boolIcon(cfg.IOAVProtection)))
	sb.WriteString(fmt.Sprintf("║   Cloud Protection:      %-31s ║\n", boolIcon(cfg.CloudProtection)))
	sb.WriteString(fmt.Sprintf("║   Tamper Protection:     %-31s ║\n", boolIcon(cfg.TamperProtection)))
	sb.WriteString(fmt.Sprintf("║   Controlled Folders:    %-31s ║\n", boolIcon(cfg.ControlledFolders)))
	sb.WriteString("╠══════════════════════════════════════════════════════════╣\n")

	sb.WriteString("║ CLOUD SETTINGS                                         ║\n")
	sb.WriteString(fmt.Sprintf("║   Cloud Block Level:     %-31s ║\n", cfg.CloudBlockLevel))
	sb.WriteString(fmt.Sprintf("║   MAPS Reporting:        %-31s ║\n", mapsLabel(cfg.MAPSReporting)))
	sb.WriteString(fmt.Sprintf("║   Sample Submission:     %-31s ║\n", sampleLabel(cfg.SubmitSamplesConsent)))
	sb.WriteString(fmt.Sprintf("║   Network Protection:    %-31s ║\n", cfg.NetworkProtection))
	sb.WriteString(fmt.Sprintf("║   PUA Protection:        %-31s ║\n", cfg.PUAProtection))
	sb.WriteString("╠══════════════════════════════════════════════════════════╣\n")

	// ASR Rules
	sb.WriteString("║ ASR RULES                                              ║\n")
	if len(cfg.ASRRules) == 0 {
		sb.WriteString("║   (none configured)                                    ║\n")
	}
	for _, rule := range cfg.ASRRules {
		name := rule.Name
		if len(name) > 44 {
			name = name[:41] + "..."
		}
		sb.WriteString(fmt.Sprintf("║   [%s] %-48s ║\n", actionIcon(rule.Action), name))
	}
	sb.WriteString("╠══════════════════════════════════════════════════════════╣\n")

	// Exclusions (security-relevant!)
	sb.WriteString("║ EXCLUSIONS (potential gaps)                             ║\n")
	if len(cfg.ExclusionPaths) == 0 && len(cfg.ExclusionProcesses) == 0 && len(cfg.ExclusionExtensions) == 0 {
		sb.WriteString("║   (none)                                               ║\n")
	}
	for _, p := range cfg.ExclusionPaths {
		if len(p) > 50 {
			p = "..." + p[len(p)-47:]
		}
		sb.WriteString(fmt.Sprintf("║   Path: %-48s ║\n", p))
	}
	for _, p := range cfg.ExclusionProcesses {
		sb.WriteString(fmt.Sprintf("║   Process: %-45s ║\n", p))
	}
	for _, e := range cfg.ExclusionExtensions {
		sb.WriteString(fmt.Sprintf("║   Extension: %-43s ║\n", e))
	}
	sb.WriteString("╠══════════════════════════════════════════════════════════╣\n")

	// AMSI Providers
	sb.WriteString("║ AMSI PROVIDERS                                         ║\n")
	if len(cfg.AMSIProviders) == 0 {
		sb.WriteString("║   (Defender only -- default)                           ║\n")
	}
	for _, p := range cfg.AMSIProviders {
		sb.WriteString(fmt.Sprintf("║   %s                                   ║\n", p))
	}
	sb.WriteString("╚══════════════════════════════════════════════════════════╝\n")

	return sb.String()
}

// ─── Parsing helpers ─────────────────────────────────────────────────────────

func parsePreferences(output string, cfg *Config) {
	lines := strings.Split(output, "\n")
	kv := make(map[string]string)
	for _, line := range lines {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 {
			key := strings.TrimSpace(parts[0])
			val := strings.TrimSpace(parts[1])
			kv[key] = val
		}
	}

	cfg.RealTimeProtection = !parseBool(kv["DisableRealtimeMonitoring"])
	cfg.BehaviorMonitoring = !parseBool(kv["DisableBehaviorMonitoring"])
	cfg.IOAVProtection = !parseBool(kv["DisableIOAVProtection"])
	cfg.CloudProtection = kv["MAPSReporting"] != "0"

	switch kv["CloudBlockLevel"] {
	case "0":
		cfg.CloudBlockLevel = "Default"
	case "1":
		cfg.CloudBlockLevel = "Moderate"
	case "2":
		cfg.CloudBlockLevel = "High"
	case "4":
		cfg.CloudBlockLevel = "HighPlus"
	case "6":
		cfg.CloudBlockLevel = "ZeroTolerance"
	default:
		cfg.CloudBlockLevel = kv["CloudBlockLevel"]
	}

	cfg.MAPSReporting = kv["MAPSReporting"]
	cfg.SubmitSamplesConsent = kv["SubmitSamplesConsent"]
	cfg.TamperProtection = parseBool(kv["IsTamperProtected"])

	switch kv["PUAProtection"] {
	case "0":
		cfg.PUAProtection = "Disabled"
	case "1":
		cfg.PUAProtection = "Enabled"
	case "2":
		cfg.PUAProtection = "AuditMode"
	default:
		cfg.PUAProtection = kv["PUAProtection"]
	}

	switch kv["EnableNetworkProtection"] {
	case "0":
		cfg.NetworkProtection = "Disabled"
	case "1":
		cfg.NetworkProtection = "Enabled"
	case "2":
		cfg.NetworkProtection = "AuditMode"
	default:
		cfg.NetworkProtection = kv["EnableNetworkProtection"]
	}

	cfg.ControlledFolders = kv["EnableControlledFolderAccess"] == "1"

	// Parse exclusions
	cfg.ExclusionPaths = parseList(kv["ExclusionPath"])
	cfg.ExclusionProcesses = parseList(kv["ExclusionProcess"])
	cfg.ExclusionExtensions = parseList(kv["ExclusionExtension"])

	// Parse ASR rules
	ruleIDs := parseList(kv["AttackSurfaceReductionRules_Ids"])
	ruleActions := parseList(kv["AttackSurfaceReductionRules_Actions"])
	for i, id := range ruleIDs {
		action := "Unknown"
		if i < len(ruleActions) {
			switch ruleActions[i] {
			case "0":
				action = "Disabled"
			case "1":
				action = "Block"
			case "2":
				action = "Audit"
			case "6":
				action = "Warn"
			default:
				action = ruleActions[i]
			}
		}
		name := id
		if n, ok := asrRuleNames[strings.ToLower(id)]; ok {
			name = n
		}
		cfg.ASRRules = append(cfg.ASRRules, ASRRule{
			ID:     id,
			Name:   name,
			Action: action,
		})
	}
}

func parseStatus(output string, cfg *Config) {
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])

		switch key {
		case "AMEngineVersion":
			cfg.EngineVersion = val
		case "AntivirusSignatureVersion":
			cfg.SignatureVersion = val
		case "AMProductVersion":
			cfg.ProductVersion = val
		case "IsTamperProtected":
			cfg.TamperProtection = parseBool(val)
		}
	}
}

func parseBool(s string) bool {
	s = strings.TrimSpace(strings.ToLower(s))
	return s == "true" || s == "1" || s == "yes"
}

func parseList(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" || s == "{}" {
		return nil
	}
	s = strings.Trim(s, "{}")
	parts := strings.Split(s, ",")
	var result []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			result = append(result, p)
		}
	}
	return result
}

func runPS(command string) (string, error) {
	cmd := exec.Command("powershell", "-NoProfile", "-Command", command)
	output, err := cmd.CombinedOutput()
	return string(output), err
}

func boolIcon(b bool) string {
	if b {
		return "ENABLED"
	}
	return "DISABLED"
}

func mapsLabel(val string) string {
	switch val {
	case "0":
		return "Disabled"
	case "1":
		return "Basic"
	case "2":
		return "Advanced"
	default:
		return val
	}
}

func sampleLabel(val string) string {
	switch val {
	case "0":
		return "Always Prompt"
	case "1":
		return "Send Safe Samples"
	case "2":
		return "Never Send"
	case "3":
		return "Send All"
	default:
		return val
	}
}

func actionIcon(action string) string {
	switch action {
	case "Block":
		return "B"
	case "Audit":
		return "A"
	case "Warn":
		return "W"
	case "Disabled":
		return "-"
	default:
		return "?"
	}
}
