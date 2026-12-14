package mde

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
)

// Indicator represents a single MDE behavioral or heuristic indicator
type Indicator struct {
	ID          string  // e.g. "MDE-BEH-001"
	Category    string  // behavioral, heuristic, cloud, amsi, network
	Name        string  // short description
	Description string  // detailed explanation
	Severity    string  // critical, high, medium, low, info
	Score       float64 // 0.0-1.0 contribution to overall risk
	Evidence    string  // what was found in the binary
	Offset      int64   // where in the binary (-1 if N/A)
	MITRETech   string  // MITRE ATT&CK technique ID
}

// AnalysisResult holds the full MDE analysis of a binary
type AnalysisResult struct {
	FileName    string
	FileSize    int
	Indicators  []Indicator
	RiskScore   float64 // aggregate 0.0-10.0
	RiskLevel   string  // CRITICAL, HIGH, MEDIUM, LOW, CLEAN
	Categories  map[string]int
	TopMITRE    []string
}

// AnalyzeFile performs MDE-style behavioral and heuristic analysis on a binary.
// This simulates how Microsoft Defender for Endpoint would evaluate a file
// through its cloud protection, behavioral analysis, and ML engines.
func AnalyzeFile(data []byte, fileName string) *AnalysisResult {
	result := &AnalysisResult{
		FileName:   fileName,
		FileSize:   len(data),
		Categories: make(map[string]int),
	}

	// Run all analysis passes
	checkSuspiciousImports(data, result)
	checkInjectionPatterns(data, result)
	checkCredentialAccess(data, result)
	checkEvasionTechniques(data, result)
	checkPersistenceMechanisms(data, result)
	checkNetworkIndicators(data, result)
	checkSuspiciousStrings(data, result)
	checkPEAnomalies(data, result)
	checkAMSIBypass(data, result)
	checkLateralMovement(data, result)

	// Calculate aggregate risk score
	var totalScore float64
	for _, ind := range result.Indicators {
		totalScore += ind.Score
		result.Categories[ind.Category]++
	}

	// Normalize to 0-10 scale
	result.RiskScore = totalScore
	if result.RiskScore > 10.0 {
		result.RiskScore = 10.0
	}

	// Set risk level
	switch {
	case result.RiskScore >= 8.0:
		result.RiskLevel = "CRITICAL"
	case result.RiskScore >= 6.0:
		result.RiskLevel = "HIGH"
	case result.RiskScore >= 4.0:
		result.RiskLevel = "MEDIUM"
	case result.RiskScore >= 2.0:
		result.RiskLevel = "LOW"
	default:
		result.RiskLevel = "CLEAN"
	}

	// Collect unique MITRE techniques
	mitreMap := make(map[string]bool)
	for _, ind := range result.Indicators {
		if ind.MITRETech != "" {
			mitreMap[ind.MITRETech] = true
		}
	}
	for tech := range mitreMap {
		result.TopMITRE = append(result.TopMITRE, tech)
	}
	sort.Strings(result.TopMITRE)

	// Sort indicators by score descending
	sort.Slice(result.Indicators, func(i, j int) bool {
		return result.Indicators[i].Score > result.Indicators[j].Score
	})

	return result
}

// ─── Analysis passes ────────────────────────────────────────────────────────

func checkSuspiciousImports(data []byte, result *AnalysisResult) {
	type apiCheck struct {
		api       string
		name      string
		desc      string
		severity  string
		score     float64
		mitre     string
	}

	checks := []apiCheck{
		// Process injection
		{"VirtualAllocEx", "Remote memory allocation", "Allocates memory in remote process -- classic injection primitive", "high", 0.8, "T1055"},
		{"WriteProcessMemory", "Remote process write", "Writes to remote process memory -- injection primitive", "high", 0.8, "T1055"},
		{"CreateRemoteThread", "Remote thread creation", "Creates thread in remote process -- process injection", "critical", 1.0, "T1055.001"},
		{"NtCreateThreadEx", "NT remote thread creation", "Low-level thread creation -- advanced injection", "critical", 1.0, "T1055"},
		{"QueueUserAPC", "APC queue injection", "Queues APC to remote thread -- APC injection", "high", 0.9, "T1055.004"},
		{"NtQueueApcThread", "NT APC injection", "Low-level APC queue -- evasion-aware injection", "critical", 1.0, "T1055.004"},
		{"RtlCreateUserThread", "RTL thread creation", "Undocumented thread creation -- evasion technique", "high", 0.9, "T1055"},
		{"NtMapViewOfSection", "Section mapping", "Maps section into process -- section injection", "high", 0.8, "T1055.012"},

		// Credential access
		{"MiniDumpWriteDump", "Minidump creation", "Creates process memory dump -- credential dumping", "critical", 1.0, "T1003.001"},
		{"CredEnumerateW", "Credential enumeration", "Enumerates stored credentials", "high", 0.7, "T1555"},
		{"CryptUnprotectData", "DPAPI decryption", "Decrypts DPAPI-protected data -- credential theft", "high", 0.8, "T1555.004"},
		{"SamIConnect", "SAM database access", "Connects to SAM database -- local credential dump", "critical", 0.9, "T1003.002"},
		{"LsaOpenPolicy", "LSA policy access", "Opens LSA policy -- privilege/credential access", "high", 0.7, "T1003"},

		// Token manipulation
		{"ImpersonateLoggedOnUser", "Token impersonation", "Impersonates logged-on user token", "high", 0.7, "T1134.001"},
		{"DuplicateTokenEx", "Token duplication", "Duplicates access token -- privilege escalation", "high", 0.7, "T1134.001"},
		{"SetThreadToken", "Thread token change", "Sets thread token -- token manipulation", "high", 0.7, "T1134"},
		{"AdjustTokenPrivileges", "Privilege adjustment", "Adjusts token privileges -- privilege escalation", "medium", 0.5, "T1134.002"},

		// Defense evasion
		{"NtUnmapViewOfSection", "Section unmapping", "Unmaps section -- process hollowing primitive", "high", 0.9, "T1055.012"},
		{"NtWriteVirtualMemory", "NT memory write", "Direct NT memory write -- EDR evasion", "high", 0.8, "T1055"},
		{"NtProtectVirtualMemory", "NT memory protection", "Changes memory protection via NT -- EDR evasion", "medium", 0.5, "T1562"},
		{"EtwEventWrite", "ETW event manipulation", "May be used to patch ETW -- logging evasion", "high", 0.7, "T1562.006"},

		// Execution
		{"WinExec", "Command execution", "Executes commands -- often used by droppers", "medium", 0.4, "T1106"},
		{"ShellExecuteW", "Shell execution", "Executes via shell -- dropper/launcher behavior", "medium", 0.3, "T1106"},

		// Discovery
		{"NetUserEnum", "User enumeration", "Enumerates local/domain users", "medium", 0.4, "T1087"},
		{"NetGroupGetUsers", "Group enumeration", "Enumerates group members -- domain recon", "medium", 0.4, "T1069"},
		{"LookupAccountSidW", "SID resolution", "Resolves SIDs to account names -- recon", "low", 0.2, "T1087"},
	}

	for _, check := range checks {
		if containsString(data, check.api) {
			result.Indicators = append(result.Indicators, Indicator{
				ID:          fmt.Sprintf("MDE-API-%03d", len(result.Indicators)+1),
				Category:    "behavioral",
				Name:        check.name,
				Description: check.desc,
				Severity:    check.severity,
				Score:       check.score,
				Evidence:    fmt.Sprintf("Import: %s", check.api),
				Offset:      int64(findString(data, check.api)),
				MITRETech:   check.mitre,
			})
		}
	}
}

func checkInjectionPatterns(data []byte, result *AnalysisResult) {
	// Check for common injection shellcode patterns
	patterns := []struct {
		bytes []byte
		name  string
		desc  string
		score float64
		mitre string
	}{
		// syscall stub patterns (direct syscall evasion)
		{[]byte{0x4C, 0x8B, 0xD1, 0xB8}, "Syscall stub", "Direct syscall pattern detected -- EDR unhooking", 0.9, "T1106"},
		// Heaven's Gate (WoW64 transition)
		{[]byte{0x6A, 0x33, 0xE8, 0x00, 0x00, 0x00, 0x00}, "Heaven's Gate", "WoW64 transition detected -- 32-to-64 bit execution", 0.8, "T1106"},
		// RWX memory pattern (VirtualAlloc with PAGE_EXECUTE_READWRITE)
		{[]byte{0x40, 0x00, 0x00, 0x00}, "PAGE_EXECUTE_READWRITE constant", "RWX memory constant -- often used for shellcode allocation", 0.3, "T1055"},
	}

	for _, p := range patterns {
		if idx := findBytes(data, p.bytes); idx >= 0 {
			result.Indicators = append(result.Indicators, Indicator{
				ID:          fmt.Sprintf("MDE-INJ-%03d", len(result.Indicators)+1),
				Category:    "heuristic",
				Name:        p.name,
				Description: p.desc,
				Severity:    "high",
				Score:       p.score,
				Evidence:    fmt.Sprintf("Pattern at 0x%X", idx),
				Offset:      int64(idx),
				MITRETech:   p.mitre,
			})
		}
	}
}

func checkCredentialAccess(data []byte, result *AnalysisResult) {
	creds := []struct {
		str   string
		name  string
		desc  string
		score float64
		mitre string
	}{
		{"sekurlsa", "Mimikatz module reference", "References sekurlsa -- credential dump module", 1.0, "T1003.001"},
		{"lsass.exe", "LSASS process reference", "References LSASS -- credential dump target", 0.9, "T1003.001"},
		{"SAM\\Domains\\Account", "SAM hive path", "References SAM registry hive -- local credential dump", 0.8, "T1003.002"},
		{"SECURITY\\Policy\\Secrets", "LSA secrets path", "References LSA secrets in registry", 0.8, "T1003.004"},
		{"dpapi", "DPAPI reference", "References DPAPI -- credential/data decryption", 0.6, "T1555.004"},
		{"mimilib", "Mimikatz library reference", "References mimilib -- SSP credential logger", 0.9, "T1547.005"},
		{"kerberos", "Kerberos reference", "References Kerberos protocol -- ticket operations", 0.4, "T1558"},
		{"ticket", "Ticket reference", "References ticket operations -- Kerberos manipulation", 0.3, "T1558"},
		{"wdigest", "WDigest reference", "References WDigest -- cleartext credential access", 0.7, "T1003.001"},
		{"ntlm", "NTLM reference", "References NTLM protocol -- hash extraction", 0.4, "T1003"},
		{"credman", "Credential Manager reference", "References Credential Manager -- stored credential access", 0.5, "T1555"},
		{"logonpasswords", "LogonPasswords reference", "References logonpasswords -- Mimikatz command", 0.9, "T1003.001"},
		{"dcsync", "DCSync reference", "References DCSync -- domain credential replication", 1.0, "T1003.006"},
		{"lsadump", "LSA dump reference", "References lsadump -- Mimikatz LSA module", 0.9, "T1003"},
	}

	for _, c := range creds {
		if containsStringCI(data, c.str) {
			result.Indicators = append(result.Indicators, Indicator{
				ID:          fmt.Sprintf("MDE-CRED-%03d", len(result.Indicators)+1),
				Category:    "behavioral",
				Name:        c.name,
				Description: c.desc,
				Severity:    severityFromScore(c.score),
				Score:       c.score,
				Evidence:    fmt.Sprintf("String: %s", c.str),
				Offset:      int64(findStringCI(data, c.str)),
				MITRETech:   c.mitre,
			})
		}
	}
}

func checkEvasionTechniques(data []byte, result *AnalysisResult) {
	evasions := []struct {
		str   string
		name  string
		desc  string
		score float64
		mitre string
	}{
		{"AmsiScanBuffer", "AMSI scan function", "References AMSI scan -- potential bypass target", 0.7, "T1562.001"},
		{"amsi.dll", "AMSI DLL reference", "References amsi.dll -- AMSI bypass preparation", 0.8, "T1562.001"},
		{"EtwEventWrite", "ETW write function", "References ETW write -- potential logging evasion", 0.6, "T1562.006"},
		{"ntdll.dll", "NTDLL reference", "References ntdll -- potential unhooking/direct syscalls", 0.3, "T1562.001"},
		{"\\KnownDlls\\", "KnownDlls reference", "References KnownDlls -- clean DLL loading for unhooking", 0.7, "T1562.001"},
		{"DbgUiRemoteBreakin", "Anti-debug reference", "References debug breakin -- anti-debugging", 0.5, "T1622"},
		{"IsDebuggerPresent", "Debugger check", "Checks for debugger -- anti-analysis", 0.4, "T1622"},
		{"NtSetInformationThread", "Thread info manipulation", "May hide threads from debugger", 0.5, "T1622"},
		{"CheckRemoteDebuggerPresent", "Remote debugger check", "Checks for remote debugger -- sandbox evasion", 0.5, "T1497.001"},
		{"GetTickCount", "Timing check", "May use timing for sandbox detection", 0.2, "T1497.003"},
		{"SleepEx", "Extended sleep", "May use sleep for sandbox evasion", 0.2, "T1497.003"},
	}

	for _, e := range evasions {
		if containsString(data, e.str) {
			result.Indicators = append(result.Indicators, Indicator{
				ID:          fmt.Sprintf("MDE-EVA-%03d", len(result.Indicators)+1),
				Category:    "evasion",
				Name:        e.name,
				Description: e.desc,
				Severity:    severityFromScore(e.score),
				Score:       e.score,
				Evidence:    fmt.Sprintf("String: %s", e.str),
				Offset:      int64(findString(data, e.str)),
				MITRETech:   e.mitre,
			})
		}
	}
}

func checkPersistenceMechanisms(data []byte, result *AnalysisResult) {
	persistence := []struct {
		str   string
		name  string
		desc  string
		score float64
		mitre string
	}{
		{"\\CurrentVersion\\Run", "Registry Run key", "References Run key -- boot persistence", 0.6, "T1547.001"},
		{"\\Services\\", "Service creation path", "References service registry -- service persistence", 0.5, "T1543.003"},
		{"schtasks", "Scheduled task reference", "References scheduled tasks -- task persistence", 0.5, "T1053.005"},
		{"\\Startup\\", "Startup folder", "References Startup folder -- boot persistence", 0.5, "T1547.001"},
		{"HKLM\\SYSTEM\\CurrentControlSet", "System registry hive", "Accesses system configuration hive", 0.3, "T1112"},
		{"\\AppInit_DLLs", "AppInit DLLs", "References AppInit DLLs -- DLL injection persistence", 0.7, "T1546.010"},
		{"WMI", "WMI reference", "References WMI -- potential WMI persistence", 0.3, "T1546.003"},
	}

	for _, p := range persistence {
		if containsStringCI(data, p.str) {
			result.Indicators = append(result.Indicators, Indicator{
				ID:          fmt.Sprintf("MDE-PER-%03d", len(result.Indicators)+1),
				Category:    "behavioral",
				Name:        p.name,
				Description: p.desc,
				Severity:    severityFromScore(p.score),
				Score:       p.score,
				Evidence:    fmt.Sprintf("String: %s", p.str),
				Offset:      int64(findStringCI(data, p.str)),
				MITRETech:   p.mitre,
			})
		}
	}
}

func checkNetworkIndicators(data []byte, result *AnalysisResult) {
	network := []struct {
		str   string
		name  string
		desc  string
		score float64
		mitre string
	}{
		{"WSAStartup", "Winsock initialization", "Initializes network -- potential C2 communication", 0.3, "T1071"},
		{"InternetOpenA", "WinInet HTTP", "Opens internet connection -- HTTP C2", 0.4, "T1071.001"},
		{"HttpSendRequestA", "HTTP request", "Sends HTTP request -- data exfiltration or C2", 0.4, "T1071.001"},
		{"URLDownloadToFile", "File download", "Downloads file from URL -- dropper behavior", 0.6, "T1105"},
		{"WinHttpOpen", "WinHTTP init", "Opens WinHTTP session -- C2 communication", 0.3, "T1071.001"},
		{"connect", "Socket connect", "Raw socket connection -- potential C2", 0.2, "T1095"},
	}

	for _, n := range network {
		if containsString(data, n.str) {
			result.Indicators = append(result.Indicators, Indicator{
				ID:          fmt.Sprintf("MDE-NET-%03d", len(result.Indicators)+1),
				Category:    "network",
				Name:        n.name,
				Description: n.desc,
				Severity:    severityFromScore(n.score),
				Score:       n.score,
				Evidence:    fmt.Sprintf("Import: %s", n.str),
				Offset:      int64(findString(data, n.str)),
				MITRETech:   n.mitre,
			})
		}
	}
}

func checkSuspiciousStrings(data []byte, result *AnalysisResult) {
	suspicious := []struct {
		str   string
		name  string
		desc  string
		score float64
		mitre string
	}{
		{"Invoke-Mimikatz", "PowerShell Mimikatz", "References Invoke-Mimikatz PowerShell module", 1.0, "T1003.001"},
		{"Invoke-Expression", "PowerShell IEX", "References Invoke-Expression -- script execution", 0.5, "T1059.001"},
		{"powershell -enc", "Encoded PowerShell", "Encoded PowerShell execution pattern", 0.7, "T1059.001"},
		{"bypass", "Bypass reference", "References bypass -- security control evasion", 0.3, "T1562"},
		{"Rubeus", "Rubeus reference", "References Rubeus -- Kerberos attack tool", 0.9, "T1558"},
		{"SharpHound", "SharpHound reference", "References SharpHound -- AD enumeration", 0.8, "T1087.002"},
		{"BloodHound", "BloodHound reference", "References BloodHound -- AD attack path tool", 0.7, "T1087.002"},
		{"Covenant", "Covenant reference", "References Covenant C2 framework", 0.8, "T1071"},
		{"Cobalt", "Cobalt Strike reference", "References Cobalt Strike -- C2 framework", 0.9, "T1071"},
		{"beacon", "Beacon reference", "References beacon -- C2 implant term", 0.4, "T1071"},
		{"meterpreter", "Meterpreter reference", "References Meterpreter -- Metasploit payload", 0.9, "T1059"},
		{"SafetyKatz", "SafetyKatz reference", "References SafetyKatz -- Mimikatz variant", 0.9, "T1003.001"},
		{"SharpDump", "SharpDump reference", "References SharpDump -- process dump tool", 0.8, "T1003.001"},
	}

	for _, s := range suspicious {
		if containsStringCI(data, s.str) {
			result.Indicators = append(result.Indicators, Indicator{
				ID:          fmt.Sprintf("MDE-STR-%03d", len(result.Indicators)+1),
				Category:    "heuristic",
				Name:        s.name,
				Description: s.desc,
				Severity:    severityFromScore(s.score),
				Score:       s.score,
				Evidence:    fmt.Sprintf("String: %s", s.str),
				Offset:      int64(findStringCI(data, s.str)),
				MITRETech:   s.mitre,
			})
		}
	}
}

func checkPEAnomalies(data []byte, result *AnalysisResult) {
	if len(data) < 64 {
		return
	}

	// Check for MZ header
	if data[0] != 'M' || data[1] != 'Z' {
		return // not a PE
	}

	// Get PE offset
	peOffset := int(binary.LittleEndian.Uint32(data[0x3C:0x40]))
	if peOffset+6 > len(data) {
		return
	}

	// Check PE signature
	if data[peOffset] != 'P' || data[peOffset+1] != 'E' {
		return
	}

	// Number of sections
	numSections := int(binary.LittleEndian.Uint16(data[peOffset+6 : peOffset+8]))

	// Check for suspicious section count
	if numSections > 10 {
		result.Indicators = append(result.Indicators, Indicator{
			ID:          fmt.Sprintf("MDE-PE-%03d", len(result.Indicators)+1),
			Category:    "heuristic",
			Name:        "High section count",
			Description: fmt.Sprintf("PE has %d sections -- unusual, may indicate packing", numSections),
			Severity:    "medium",
			Score:       0.4,
			Evidence:    fmt.Sprintf("%d sections", numSections),
			Offset:      int64(peOffset + 6),
		})
	}

	// Check for section names
	suspiciousSections := []string{".upx", "UPX", ".pack", ".vmp", ".themida", ".aspack"}
	optHeaderSize := int(binary.LittleEndian.Uint16(data[peOffset+20 : peOffset+22]))
	sectionStart := peOffset + 24 + optHeaderSize

	for i := 0; i < numSections && sectionStart+40*(i+1) <= len(data); i++ {
		secNameBytes := data[sectionStart+40*i : sectionStart+40*i+8]
		secName := strings.TrimRight(string(secNameBytes), "\x00")

		for _, susp := range suspiciousSections {
			if strings.EqualFold(secName, susp) {
				result.Indicators = append(result.Indicators, Indicator{
					ID:          fmt.Sprintf("MDE-PE-%03d", len(result.Indicators)+1),
					Category:    "heuristic",
					Name:        "Packer section detected",
					Description: fmt.Sprintf("Section '%s' indicates packing -- evasion", secName),
					Severity:    "high",
					Score:       0.7,
					Evidence:    fmt.Sprintf("Section: %s", secName),
					Offset:      int64(sectionStart + 40*i),
					MITRETech:   "T1027.002",
				})
			}
		}

		// Check for RWX sections
		secChars := binary.LittleEndian.Uint32(data[sectionStart+40*i+36 : sectionStart+40*i+40])
		isExec := secChars&0x20000000 != 0
		isWrite := secChars&0x80000000 != 0
		isRead := secChars&0x40000000 != 0

		if isExec && isWrite && isRead {
			result.Indicators = append(result.Indicators, Indicator{
				ID:          fmt.Sprintf("MDE-PE-%03d", len(result.Indicators)+1),
				Category:    "heuristic",
				Name:        "RWX section",
				Description: fmt.Sprintf("Section '%s' is Read+Write+Execute -- self-modifying code or packed", secName),
				Severity:    "high",
				Score:       0.6,
				Evidence:    fmt.Sprintf("Section: %s (RWX)", secName),
				Offset:      int64(sectionStart + 40*i),
				MITRETech:   "T1027.002",
			})
		}
	}

	// Check for high entropy (simple heuristic: ratio of unique bytes)
	if len(data) > 1024 {
		sample := data[:1024]
		unique := make(map[byte]bool)
		for _, b := range sample {
			unique[b] = true
		}
		entropyRatio := float64(len(unique)) / 256.0
		if entropyRatio > 0.9 {
			result.Indicators = append(result.Indicators, Indicator{
				ID:          fmt.Sprintf("MDE-PE-%03d", len(result.Indicators)+1),
				Category:    "heuristic",
				Name:        "High entropy header",
				Description: "High byte diversity in header region -- possible encryption or packing",
				Severity:    "medium",
				Score:       0.5,
				Evidence:    fmt.Sprintf("Entropy ratio: %.2f", entropyRatio),
				Offset:      0,
				MITRETech:   "T1027",
			})
		}
	}
}

func checkAMSIBypass(data []byte, result *AnalysisResult) {
	amsiPatterns := []struct {
		str   string
		name  string
		desc  string
		score float64
	}{
		{"AmsiInitialize", "AMSI init reference", "References AMSI initialization -- potential patch target", 0.5},
		{"AmsiOpenSession", "AMSI session reference", "References AMSI session -- potential bypass", 0.4},
		{"AmsiScanString", "AMSI string scan", "References AMSI string scanning function", 0.4},
		{"AmsiUacInitialize", "AMSI UAC reference", "References AMSI UAC initialization", 0.4},
		{"amsiContext", "AMSI context reference", "References AMSI context -- memory patching target", 0.6},
		{"amsiSession", "AMSI session reference", "References AMSI session object", 0.4},
	}

	for _, a := range amsiPatterns {
		if containsString(data, a.str) {
			result.Indicators = append(result.Indicators, Indicator{
				ID:          fmt.Sprintf("MDE-AMSI-%03d", len(result.Indicators)+1),
				Category:    "amsi",
				Name:        a.name,
				Description: a.desc,
				Severity:    severityFromScore(a.score),
				Score:       a.score,
				Evidence:    fmt.Sprintf("String: %s", a.str),
				Offset:      int64(findString(data, a.str)),
				MITRETech:   "T1562.001",
			})
		}
	}
}

func checkLateralMovement(data []byte, result *AnalysisResult) {
	lateral := []struct {
		str   string
		name  string
		desc  string
		score float64
		mitre string
	}{
		{"\\\\pipe\\", "Named pipe reference", "References named pipes -- lateral movement or IPC", 0.4, "T1021"},
		{"\\ADMIN$", "Admin share reference", "References admin share -- remote execution", 0.7, "T1021.002"},
		{"\\IPC$", "IPC share reference", "References IPC share -- remote enumeration", 0.5, "T1021.002"},
		{"\\C$", "C$ share reference", "References C$ share -- remote file access", 0.6, "T1021.002"},
		{"WNetAddConnection", "Network connection", "Adds network connection -- lateral movement", 0.5, "T1021.002"},
		{"NetUseAdd", "Net use reference", "Adds network share connection", 0.4, "T1021.002"},
		{"psexec", "PsExec reference", "References PsExec -- remote execution tool", 0.8, "T1021.002"},
		{"wmic", "WMIC reference", "References WMIC -- remote WMI execution", 0.5, "T1047"},
		{"winrm", "WinRM reference", "References WinRM -- remote management", 0.5, "T1021.006"},
		{"Invoke-Command", "PS remoting", "References PowerShell remoting -- remote execution", 0.5, "T1021.006"},
	}

	for _, l := range lateral {
		if containsStringCI(data, l.str) {
			result.Indicators = append(result.Indicators, Indicator{
				ID:          fmt.Sprintf("MDE-LAT-%03d", len(result.Indicators)+1),
				Category:    "behavioral",
				Name:        l.name,
				Description: l.desc,
				Severity:    severityFromScore(l.score),
				Score:       l.score,
				Evidence:    fmt.Sprintf("String: %s", l.str),
				Offset:      int64(findStringCI(data, l.str)),
				MITRETech:   l.mitre,
			})
		}
	}
}

// ─── Helpers ────────────────────────────────────────────────────────────────

func containsString(data []byte, s string) bool {
	return findString(data, s) >= 0
}

func findString(data []byte, s string) int {
	needle := []byte(s)
	for i := 0; i <= len(data)-len(needle); i++ {
		found := true
		for j := 0; j < len(needle); j++ {
			if data[i+j] != needle[j] {
				found = false
				break
			}
		}
		if found {
			return i
		}
	}
	return -1
}

func containsStringCI(data []byte, s string) bool {
	return findStringCI(data, s) >= 0
}

func findStringCI(data []byte, s string) int {
	lower := strings.ToLower(s)
	needle := []byte(lower)
	if len(needle) > len(data) {
		return -1
	}
	for i := 0; i <= len(data)-len(needle); i++ {
		found := true
		for j := 0; j < len(needle); j++ {
			b := data[i+j]
			// fast lowercase for ASCII
			if b >= 'A' && b <= 'Z' {
				b += 32
			}
			if b != needle[j] {
				found = false
				break
			}
		}
		if found {
			return i
		}
	}
	return -1
}

func findBytes(data, pattern []byte) int {
	if len(pattern) > len(data) {
		return -1
	}
	for i := 0; i <= len(data)-len(pattern); i++ {
		found := true
		for j := 0; j < len(pattern); j++ {
			if data[i+j] != pattern[j] {
				found = false
				break
			}
		}
		if found {
			return i
		}
	}
	return -1
}

func severityFromScore(score float64) string {
	switch {
	case score >= 0.9:
		return "critical"
	case score >= 0.7:
		return "high"
	case score >= 0.4:
		return "medium"
	default:
		return "low"
	}
}

// ─── Output formatting ─────────────────────────────────────────────────────

// FormatResult returns a formatted MDE analysis report
func FormatResult(r *AnalysisResult) string {
	if len(r.Indicators) == 0 {
		return "  No MDE-relevant indicators found.\n"
	}

	var sb strings.Builder

	sb.WriteString(fmt.Sprintf("  Risk Score:  %.1f / 10.0  [%s]\n", r.RiskScore, r.RiskLevel))
	sb.WriteString(fmt.Sprintf("  Indicators:  %d found\n", len(r.Indicators)))

	if len(r.TopMITRE) > 0 {
		sb.WriteString(fmt.Sprintf("  MITRE:       %s\n", strings.Join(r.TopMITRE, ", ")))
	}

	sb.WriteString("\n  Categories:\n")
	cats := make([]string, 0, len(r.Categories))
	for cat := range r.Categories {
		cats = append(cats, cat)
	}
	sort.Strings(cats)
	for _, cat := range cats {
		sb.WriteString(fmt.Sprintf("    %-15s %d indicators\n", cat, r.Categories[cat]))
	}

	sb.WriteString("\n  Indicators (sorted by severity):\n\n")

	for i, ind := range r.Indicators {
		if i >= 30 { // cap display
			sb.WriteString(fmt.Sprintf("  ... and %d more indicators\n", len(r.Indicators)-30))
			break
		}

		sevTag := strings.ToUpper(ind.Severity)
		sb.WriteString(fmt.Sprintf("  [%s] %s\n", sevTag, ind.Name))
		sb.WriteString(fmt.Sprintf("      %s\n", ind.Description))
		sb.WriteString(fmt.Sprintf("      Evidence:  %s\n", ind.Evidence))
		if ind.Offset >= 0 {
			sb.WriteString(fmt.Sprintf("      Offset:    0x%08X\n", ind.Offset))
		}
		if ind.MITRETech != "" {
			sb.WriteString(fmt.Sprintf("      MITRE:     %s\n", ind.MITRETech))
		}
		sb.WriteString(fmt.Sprintf("      Score:     %.1f\n\n", ind.Score))
	}

	return sb.String()
}
