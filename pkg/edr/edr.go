package edr

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// EDRProduct represents a detected EDR/AV product
type EDRProduct struct {
	Name       string
	Vendor     string
	Running    bool
	Service    string
	Process    string
	Version    string
	Category   string // "AV", "EDR", "XDR"
}

// HookInfo represents a detected userland hook in a DLL
type HookInfo struct {
	DLL        string // e.g. "ntdll.dll"
	Function   string // e.g. "NtAllocateVirtualMemory"
	Hooked     bool
	HookType   string // "inline_jmp", "inline_mov_jmp", "syscall_stub_modified", "clean"
	OrigBytes  string // first bytes as hex
	Category   string // "process", "memory", "file", "registry", "network", "token"
}

// ASRRule represents an Attack Surface Reduction rule
type ASRRule struct {
	GUID        string
	Name        string
	State       string // "Disabled", "Block", "Audit", "Warn"
	StateCode   int
}

// AMSIProvider represents a registered AMSI provider
type AMSIProvider struct {
	CLSID       string
	Name        string
	Path        string
}

// AuditResult holds the full EDR audit
type AuditResult struct {
	EDRProducts    []EDRProduct
	Hooks          []HookInfo
	ASRRules       []ASRRule
	AMSIProviders  []AMSIProvider
	MDE            MDEStatus
	Summary        AuditSummaryData
}

// MDEStatus holds MDE-specific info
type MDEStatus struct {
	Present         bool
	SenseRunning    bool
	SenseVersion    string
	OrgID           string
	OnboardingState string // "Onboarded", "Not onboarded"
	SampleSharing   bool
	CloudEnabled    bool
	TamperProtected bool
}

// AuditSummaryData is a quick overview
type AuditSummaryData struct {
	TotalEDRs       int
	TotalHooks      int
	HookedFunctions int
	ASRBlocking     int
	ASRAuditing     int
	RiskLevel       string // "LOW", "MEDIUM", "HIGH", "CRITICAL"
}

// Known EDR products — process name to product mapping
var knownEDRs = map[string]EDRProduct{
	"mssense.exe":           {Name: "Microsoft Defender for Endpoint", Vendor: "Microsoft", Category: "EDR", Service: "Sense"},
	"msmpeng.exe":           {Name: "Windows Defender Antivirus", Vendor: "Microsoft", Category: "AV", Service: "WinDefend"},
	"csfalconservice.exe":   {Name: "CrowdStrike Falcon", Vendor: "CrowdStrike", Category: "EDR", Service: "CSFalconService"},
	"csfalconcontainer.exe": {Name: "CrowdStrike Falcon", Vendor: "CrowdStrike", Category: "EDR"},
	"cb.exe":                {Name: "Carbon Black", Vendor: "VMware", Category: "EDR", Service: "CbDefense"},
	"cbcomms.exe":           {Name: "Carbon Black Cloud", Vendor: "VMware", Category: "EDR"},
	"repux.exe":             {Name: "Carbon Black Response", Vendor: "VMware", Category: "EDR"},
	"cylancesvc.exe":        {Name: "Cylance", Vendor: "BlackBerry", Category: "AV", Service: "CylanceSvc"},
	"taniumclient.exe":      {Name: "Tanium", Vendor: "Tanium", Category: "EDR", Service: "Tanium Client"},
	"sentinelagent.exe":     {Name: "SentinelOne", Vendor: "SentinelOne", Category: "EDR", Service: "SentinelAgent"},
	"sentinelone.exe":       {Name: "SentinelOne", Vendor: "SentinelOne", Category: "EDR"},
	"xagt.exe":              {Name: "FireEye/Trellix Endpoint", Vendor: "Trellix", Category: "EDR", Service: "xagt"},
	"fireeye.exe":           {Name: "FireEye Endpoint", Vendor: "Trellix", Category: "EDR"},
	"elastic-agent.exe":     {Name: "Elastic Agent", Vendor: "Elastic", Category: "EDR", Service: "Elastic Agent"},
	"elastic-endpoint.exe":  {Name: "Elastic Endpoint", Vendor: "Elastic", Category: "EDR"},
	"fortiedr.exe":          {Name: "FortiEDR", Vendor: "Fortinet", Category: "EDR", Service: "FortiEDR"},
	"cybereason.exe":        {Name: "Cybereason", Vendor: "Cybereason", Category: "EDR"},
	"crssvc.exe":            {Name: "Cybereason", Vendor: "Cybereason", Category: "EDR", Service: "CybereasonCRS"},
	"eset_service.exe":      {Name: "ESET Endpoint Security", Vendor: "ESET", Category: "AV", Service: "ekrn"},
	"ekrn.exe":              {Name: "ESET Kernel Service", Vendor: "ESET", Category: "AV"},
	"savservice.exe":        {Name: "Sophos Endpoint", Vendor: "Sophos", Category: "AV", Service: "SAVService"},
	"sophoshealth.exe":      {Name: "Sophos Health", Vendor: "Sophos", Category: "EDR"},
	"hmpalert.exe":          {Name: "Sophos Intercept X", Vendor: "Sophos", Category: "EDR"},
	"kavfs.exe":             {Name: "Kaspersky Endpoint Security", Vendor: "Kaspersky", Category: "AV"},
	"avp.exe":               {Name: "Kaspersky", Vendor: "Kaspersky", Category: "AV", Service: "AVP"},
	"traps.exe":             {Name: "Palo Alto Cortex XDR (Traps)", Vendor: "Palo Alto", Category: "XDR"},
	"cytraps.exe":           {Name: "Palo Alto Cortex XDR", Vendor: "Palo Alto", Category: "XDR", Service: "CyveraService"},
	"cortex xdr.exe":        {Name: "Cortex XDR", Vendor: "Palo Alto", Category: "XDR"},
	"sfc.exe":               {Name: "Trend Micro Apex One", Vendor: "Trend Micro", Category: "EDR"},
	"tmbmsrv.exe":           {Name: "Trend Micro", Vendor: "Trend Micro", Category: "AV"},
	"bdagent.exe":           {Name: "Bitdefender", Vendor: "Bitdefender", Category: "AV"},
	"bdservicehost.exe":     {Name: "Bitdefender GravityZone", Vendor: "Bitdefender", Category: "EDR"},
	"epintegrationservice.exe": {Name: "Bitdefender Endpoint", Vendor: "Bitdefender", Category: "EDR"},
	"harfanglab.exe":        {Name: "HarfangLab EDR", Vendor: "HarfangLab", Category: "EDR"},
	"wazuh-agent.exe":       {Name: "Wazuh", Vendor: "Wazuh", Category: "EDR", Service: "WazuhSvc"},
}

// Critical NT functions to check for hooks
var criticalFunctions = []struct {
	Name     string
	Category string
}{
	// Memory
	{"NtAllocateVirtualMemory", "memory"},
	{"NtProtectVirtualMemory", "memory"},
	{"NtWriteVirtualMemory", "memory"},
	{"NtReadVirtualMemory", "memory"},
	{"NtMapViewOfSection", "memory"},
	{"NtUnmapViewOfSection", "memory"},
	{"NtCreateSection", "memory"},
	// Process
	{"NtCreateProcess", "process"},
	{"NtCreateProcessEx", "process"},
	{"NtCreateThreadEx", "process"},
	{"NtOpenProcess", "process"},
	{"NtOpenThread", "process"},
	{"NtSuspendThread", "process"},
	{"NtResumeThread", "process"},
	{"NtQueueApcThread", "process"},
	{"NtQueueApcThreadEx", "process"},
	{"NtSetContextThread", "process"},
	{"NtGetContextThread", "process"},
	// Token
	{"NtOpenProcessToken", "token"},
	{"NtOpenProcessTokenEx", "token"},
	{"NtDuplicateToken", "token"},
	{"NtAdjustPrivilegesToken", "token"},
	{"NtSetInformationToken", "token"},
	// File
	{"NtCreateFile", "file"},
	{"NtWriteFile", "file"},
	{"NtReadFile", "file"},
	{"NtDeleteFile", "file"},
	{"NtSetInformationFile", "file"},
	// Registry
	{"NtOpenKey", "registry"},
	{"NtSetValueKey", "registry"},
	{"NtCreateKey", "registry"},
	// Network
	{"NtDeviceIoControlFile", "network"},
}

// ASR rule GUIDs and names
var asrRuleNames = map[string]string{
	"56a863a9-875e-4185-98a7-b882c64b5ce5": "Block abuse of exploited vulnerable signed drivers",
	"7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c": "Block Adobe Reader from creating child processes",
	"d4f940ab-401b-4efc-aadc-ad5f3c50688a": "Block all Office applications from creating child processes",
	"9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2": "Block credential stealing from LSASS",
	"be9ba2d9-53ea-4cdc-84e5-9b1eeee46550": "Block executable content from email client and webmail",
	"01443614-cd74-433a-b99e-2ecdc07bfc25": "Block executable files from running unless they meet criteria",
	"5beb7efe-fd9a-4556-801d-275e5ffc04cc": "Block execution of potentially obfuscated scripts",
	"d3e037e1-3eb8-44c8-a917-57927947596d": "Block JavaScript or VBScript from launching downloaded content",
	"3b576869-a4ec-4529-8536-b80a7769e899": "Block Office applications from creating executable content",
	"75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84": "Block Office applications from injecting code into other processes",
	"26190899-1602-49e8-8b27-eb1d0a1ce869": "Block Office communication app from creating child processes",
	"e6db77e5-3df2-4cf1-b95a-636979351e5b": "Block persistence through WMI event subscription",
	"d1e49aac-8f56-4280-b9ba-993a6d77406c": "Block process creations originating from PSExec and WMI commands",
	"33ddedf1-c6e0-47cb-833e-de6133960387": "Block rebooting machine in Safe Mode",
	"b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4": "Block untrusted and unsigned processes that run from USB",
	"c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb": "Block use of copied or impersonated system tools",
	"a8f5898e-1dc8-49a9-9878-85004b8a61e6": "Block Webshell creation for Servers",
	"92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b": "Block Win32 API calls from Office macros",
	"c1db55ab-c21a-4637-bb3f-a12568109d35": "Use advanced protection against ransomware",
}

// Audit performs a full EDR audit
func Audit(ctx context.Context) (*AuditResult, error) {
	result := &AuditResult{}

	// 1. Detect running EDR products
	products, err := detectEDRs(ctx)
	if err == nil {
		result.EDRProducts = products
	}

	// 2. Check MDE specific status
	mde, err := checkMDE(ctx)
	if err == nil {
		result.MDE = mde
	}

	// 3. Detect ntdll hooks
	hooks, err := detectHooks(ctx)
	if err == nil {
		result.Hooks = hooks
	}

	// 4. Enumerate ASR rules
	asr, err := enumerateASR(ctx)
	if err == nil {
		result.ASRRules = asr
	}

	// 5. Enumerate AMSI providers
	amsi, err := enumerateAMSI(ctx)
	if err == nil {
		result.AMSIProviders = amsi
	}

	// Build summary
	result.Summary = buildSummary(result)

	return result, nil
}

// detectEDRs finds running EDR/AV products
func detectEDRs(ctx context.Context) ([]EDRProduct, error) {
	// Get all running processes
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command",
		`Get-Process | Select-Object -Property ProcessName,Id | ForEach-Object { $_.ProcessName.ToLower() }`)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return nil, err
	}

	seen := map[string]bool{}
	var products []EDRProduct

	for _, line := range strings.Split(string(output), "\n") {
		proc := strings.TrimSpace(line)
		if proc == "" {
			continue
		}

		procExe := proc + ".exe"
		if edr, ok := knownEDRs[procExe]; ok && !seen[edr.Name] {
			seen[edr.Name] = true
			edr.Running = true
			edr.Process = procExe
			products = append(products, edr)
		}
	}

	return products, nil
}

// checkMDE checks Microsoft Defender for Endpoint status
func checkMDE(ctx context.Context) (MDEStatus, error) {
	status := MDEStatus{}

	// Check if MsSense service exists and is running
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command", `
$sense = Get-Service -Name 'Sense' -ErrorAction SilentlyContinue
if ($sense) {
    "PRESENT"
    $sense.Status
} else {
    "NOT_PRESENT"
}
`)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return status, err
	}

	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	senseExists := false
	if len(lines) >= 1 && strings.TrimSpace(lines[0]) == "PRESENT" {
		senseExists = true
		if len(lines) >= 2 && strings.TrimSpace(lines[1]) == "Running" {
			status.SenseRunning = true
		}
	}
	if !senseExists {
		return status, nil
	}

	// Get MDE details from registry
	cmd2 := exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command", `
$path = 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection'
if (Test-Path $path) {
    $props = Get-ItemProperty -Path $path -ErrorAction SilentlyContinue
    "OnboardingState=$($props.OnboardingState)"
    "OrgId=$($props.OrgId)"
    "SampleCollection=$($props.AllowSampleCollection)"
}
$status = 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status'
if (Test-Path $status) {
    $st = Get-ItemProperty -Path $status -ErrorAction SilentlyContinue
    "OnboardingStatus=$($st.OnboardingState)"
}
`)
	output2, err := cmd2.CombinedOutput()
	if err == nil {
		for _, line := range strings.Split(string(output2), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "OnboardingState=1") || strings.HasPrefix(line, "OnboardingStatus=1") {
				status.OnboardingState = "Onboarded"
			}
			if strings.HasPrefix(line, "OrgId=") {
				status.OrgID = strings.TrimPrefix(line, "OrgId=")
			}
			if strings.HasPrefix(line, "SampleCollection=1") {
				status.SampleSharing = true
			}
		}
	}

	if status.OnboardingState == "" {
		status.OnboardingState = "Not onboarded"
	}

	// MDE is truly "present" only if Sense is running or machine is onboarded.
	// The Sense service exists on all Win10/11 Pro/Enterprise by default,
	// but that alone does NOT mean MDE is deployed.
	status.Present = status.SenseRunning || status.OnboardingState == "Onboarded"

	return status, nil
}

// detectHooks checks ntdll.dll for inline hooks by comparing disk vs memory
func detectHooks(ctx context.Context) ([]HookInfo, error) {
	// PowerShell script to compare ntdll on disk vs in memory
	// Reads the first 8 bytes of each exported Nt* function
	psScript := `
$ntdllPath = "$env:SystemRoot\System32\ntdll.dll"
$diskBytes = [System.IO.File]::ReadAllBytes($ntdllPath)

# Load fresh copy to compare
$freshNtdll = [System.Reflection.Assembly]::LoadFile($ntdllPath)

# Get the in-memory ntdll module
$proc = [System.Diagnostics.Process]::GetCurrentProcess()
$ntdllMod = $proc.Modules | Where-Object { $_.ModuleName -eq 'ntdll.dll' } | Select-Object -First 1

if (-not $ntdllMod) { return }

$baseAddr = $ntdllMod.BaseAddress

# Use P/Invoke to read memory
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class MemReader {
    [DllImport("kernel32.dll")]
    public static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, int nSize, out int lpNumberOfBytesRead);

    [DllImport("dbghelp.dll", SetLastError=true)]
    public static extern IntPtr ImageRvaToVa(IntPtr NtHeaders, IntPtr Base, uint Rva, IntPtr LastRvaSection);

    [DllImport("kernel32.dll")]
    public static extern IntPtr GetCurrentProcess();
}
"@ -ErrorAction SilentlyContinue

# Parse PE to find exports
$dosHeader = [System.BitConverter]::ToInt32($diskBytes, 60) # e_lfanew
$exportDirRVA = [System.BitConverter]::ToInt32($diskBytes, $dosHeader + 24 + 96 + 8*0) # first data directory = export
$exportDirSize = [System.BitConverter]::ToInt32($diskBytes, $dosHeader + 24 + 96 + 8*0 + 4)

# Simple: just check a list of known functions by getting their address via GetProcAddress
Add-Type @"
using System;
using System.Runtime.InteropServices;
public class NtCheck {
    [DllImport("kernel32.dll")]
    public static extern IntPtr GetModuleHandle(string lpModuleName);
    [DllImport("kernel32.dll")]
    public static extern IntPtr GetProcAddress(IntPtr hModule, string lpProcName);
}
"@ -ErrorAction SilentlyContinue

$hNtdll = [NtCheck]::GetModuleHandle("ntdll.dll")
$functions = @(FUNCTION_LIST)

foreach ($fn in $functions) {
    $addr = [NtCheck]::GetProcAddress($hNtdll, $fn)
    if ($addr -eq [IntPtr]::Zero) { continue }

    $buf = New-Object byte[] 16
    $bytesRead = 0
    [MemReader]::ReadProcessMemory([MemReader]::GetCurrentProcess(), $addr, $buf, 16, [ref]$bytesRead) | Out-Null

    $hex = ($buf | ForEach-Object { $_.ToString("X2") }) -join " "

    # Check for hooks:
    # Normal syscall stub: 4C 8B D1 B8 xx xx 00 00 (mov r10,rcx; mov eax,SSN)
    # JMP hook: E9 xx xx xx xx (near jump) or FF 25 (indirect jump)
    $hookType = "clean"
    if ($buf[0] -eq 0xE9) { $hookType = "inline_jmp" }
    elseif ($buf[0] -eq 0xFF -and $buf[1] -eq 0x25) { $hookType = "inline_mov_jmp" }
    elseif ($buf[0] -eq 0x4C -and $buf[1] -eq 0x8B -and $buf[2] -eq 0xD1 -and $buf[3] -eq 0xB8) { $hookType = "clean" }
    elseif ($buf[0] -ne 0x4C) { $hookType = "syscall_stub_modified" }

    "$fn|$hookType|$hex"
}
`

	// Build function list string
	var fnList []string
	for _, f := range criticalFunctions {
		fnList = append(fnList, fmt.Sprintf(`"%s"`, f.Name))
	}
	psScript = strings.Replace(psScript, "@(FUNCTION_LIST)", "@("+strings.Join(fnList, ",")+")", 1)

	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command", psScript)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("hook detection failed: %w", err)
	}

	// Build category map
	catMap := map[string]string{}
	for _, f := range criticalFunctions {
		catMap[f.Name] = f.Category
	}

	var hooks []HookInfo
	for _, line := range strings.Split(string(output), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "|", 3)
		if len(parts) < 3 {
			continue
		}

		hook := HookInfo{
			DLL:       "ntdll.dll",
			Function:  parts[0],
			HookType:  parts[1],
			Hooked:    parts[1] != "clean",
			OrigBytes: parts[2],
			Category:  catMap[parts[0]],
		}
		hooks = append(hooks, hook)
	}

	return hooks, nil
}

// enumerateASR lists all ASR rules and their states
func enumerateASR(ctx context.Context) ([]ASRRule, error) {
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command", `
$prefs = Get-MpPreference -ErrorAction SilentlyContinue
if ($prefs.AttackSurfaceReductionRules_Ids) {
    for ($i=0; $i -lt $prefs.AttackSurfaceReductionRules_Ids.Count; $i++) {
        $id = $prefs.AttackSurfaceReductionRules_Ids[$i]
        $action = 0
        if ($i -lt $prefs.AttackSurfaceReductionRules_Actions.Count) {
            $action = $prefs.AttackSurfaceReductionRules_Actions[$i]
        }
        "$id|$action"
    }
}
`)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return nil, err
	}

	var rules []ASRRule
	for _, line := range strings.Split(string(output), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "|", 2)
		if len(parts) < 2 {
			continue
		}

		guid := strings.ToLower(strings.TrimSpace(parts[0]))
		stateCode := 0
		fmt.Sscanf(parts[1], "%d", &stateCode)

		stateName := "Disabled"
		switch stateCode {
		case 1:
			stateName = "Block"
		case 2:
			stateName = "Audit"
		case 6:
			stateName = "Warn"
		}

		name := guid
		if n, ok := asrRuleNames[guid]; ok {
			name = n
		}

		rules = append(rules, ASRRule{
			GUID:      guid,
			Name:      name,
			State:     stateName,
			StateCode: stateCode,
		})
	}

	return rules, nil
}

// enumerateAMSI lists registered AMSI providers
func enumerateAMSI(ctx context.Context) ([]AMSIProvider, error) {
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command", `
$amsiPath = 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers'
if (Test-Path $amsiPath) {
    Get-ChildItem $amsiPath | ForEach-Object {
        $clsid = $_.PSChildName
        $name = ""
        try {
            $comPath = "HKLM:\SOFTWARE\Classes\CLSID\$clsid"
            if (Test-Path $comPath) {
                $name = (Get-ItemProperty -Path $comPath -ErrorAction SilentlyContinue).'(default)'
            }
            $inproc = "HKLM:\SOFTWARE\Classes\CLSID\$clsid\InprocServer32"
            $dll = ""
            if (Test-Path $inproc) {
                $dll = (Get-ItemProperty -Path $inproc -ErrorAction SilentlyContinue).'(default)'
            }
        } catch {}
        "$clsid|$name|$dll"
    }
}
`)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return nil, err
	}

	var providers []AMSIProvider
	for _, line := range strings.Split(string(output), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "|", 3)
		if len(parts) < 3 {
			continue
		}

		providers = append(providers, AMSIProvider{
			CLSID: parts[0],
			Name:  parts[1],
			Path:  parts[2],
		})
	}

	return providers, nil
}

func buildSummary(result *AuditResult) AuditSummaryData {
	s := AuditSummaryData{
		TotalEDRs: len(result.EDRProducts),
	}

	for _, h := range result.Hooks {
		s.TotalHooks++
		if h.Hooked {
			s.HookedFunctions++
		}
	}

	for _, r := range result.ASRRules {
		switch r.State {
		case "Block":
			s.ASRBlocking++
		case "Audit":
			s.ASRAuditing++
		}
	}

	// Count real EDR/XDR products (not just basic Windows Defender AV)
	realEDRCount := 0
	for _, p := range result.EDRProducts {
		if p.Category == "EDR" || p.Category == "XDR" {
			realEDRCount++
		}
	}

	// Calculate risk level
	// - CRITICAL: MDE actively running and onboarded
	// - HIGH: real EDR/XDR products, or many hooked functions, or heavy ASR
	// - MEDIUM: some hooks, or ASR blocking present
	// - LOW: only basic AV (Windows Defender) with no hooks/ASR
	if result.MDE.Present && result.MDE.SenseRunning {
		s.RiskLevel = "CRITICAL"
	} else if s.HookedFunctions > 5 {
		s.RiskLevel = "HIGH"
	} else if realEDRCount > 0 || s.ASRBlocking > 3 {
		s.RiskLevel = "HIGH"
	} else if s.HookedFunctions > 0 || s.ASRBlocking > 0 {
		s.RiskLevel = "MEDIUM"
	} else {
		s.RiskLevel = "LOW"
	}

	return s
}

// FormatReport returns a formatted report of the EDR audit
func FormatReport(result *AuditResult) string {
	var sb strings.Builder

	// Risk banner
	riskColor := "\033[92m" // green
	switch result.Summary.RiskLevel {
	case "MEDIUM":
		riskColor = "\033[93m" // yellow
	case "HIGH":
		riskColor = "\033[91m" // red
	case "CRITICAL":
		riskColor = "\033[91;1m" // bright red bold
	}
	reset := "\033[0m"
	gray := "\033[90m"
	cyan := "\033[36m"
	yellow := "\033[33m"
	green := "\033[92m"
	red := "\033[91m"
	bold := "\033[1m"

	sb.WriteString(fmt.Sprintf("\n%s┌──────────────────────────────────────────────────────────┐%s\n", cyan, reset))
	sb.WriteString(fmt.Sprintf("%s│%s            EDR / ENDPOINT SECURITY AUDIT                 %s│%s\n", cyan, bold, cyan, reset))
	sb.WriteString(fmt.Sprintf("%s├──────────────────────────────────────────────────────────┤%s\n", cyan, reset))
	sb.WriteString(fmt.Sprintf("%s│%s Risk Level: %s%-44s%s│%s\n", cyan, reset, riskColor, result.Summary.RiskLevel, cyan, reset))
	sb.WriteString(fmt.Sprintf("%s└──────────────────────────────────────────────────────────┘%s\n", cyan, reset))

	// EDR Products
	sb.WriteString(fmt.Sprintf("\n%s── EDR/AV Products (%d found) ──%s\n", cyan, len(result.EDRProducts), reset))
	if len(result.EDRProducts) == 0 {
		sb.WriteString(fmt.Sprintf("  %s[+] No EDR/AV products detected%s\n", green, reset))
	}
	for _, p := range result.EDRProducts {
		icon := green + "[*]" + reset
		if p.Category == "EDR" || p.Category == "XDR" {
			icon = red + "[!]" + reset
		}
		sb.WriteString(fmt.Sprintf("  %s %s%-30s%s %s[%s]%s  %s%s%s\n",
			icon, bold, p.Name, reset, gray, p.Category, reset, yellow, p.Vendor, reset))
		if p.Process != "" {
			sb.WriteString(fmt.Sprintf("    %sProcess: %s  Service: %s%s\n", gray, p.Process, p.Service, reset))
		}
	}

	// MDE Status
	if result.MDE.Present {
		sb.WriteString(fmt.Sprintf("\n%s── Microsoft Defender for Endpoint ──%s\n", red, reset))
		sb.WriteString(fmt.Sprintf("  %s[!] MDE IS PRESENT%s\n", red+bold, reset))
		running := red + "Running" + reset
		if !result.MDE.SenseRunning {
			running = green + "Stopped" + reset
		}
		sb.WriteString(fmt.Sprintf("  %sSense Service:%s   %s\n", gray, reset, running))
		sb.WriteString(fmt.Sprintf("  %sOnboarding:%s      %s\n", gray, reset, result.MDE.OnboardingState))
		if result.MDE.OrgID != "" {
			sb.WriteString(fmt.Sprintf("  %sOrg ID:%s          %s\n", gray, reset, result.MDE.OrgID))
		}
		sb.WriteString(fmt.Sprintf("  %sSample Sharing:%s  %v\n", gray, reset, result.MDE.SampleSharing))
		sb.WriteString(fmt.Sprintf("\n  %s[!] WARNING: MDE provides behavioral detection beyond static%s\n", yellow, reset))
		sb.WriteString(fmt.Sprintf("  %s   signatures. Signature bypass alone will NOT evade MDE.%s\n", yellow, reset))
		sb.WriteString(fmt.Sprintf("  %s   Expect: ETW telemetry, kernel callbacks, cloud ML.%s\n", yellow, reset))
	} else {
		sb.WriteString(fmt.Sprintf("\n%s── Microsoft Defender for Endpoint ──%s\n", cyan, reset))
		sb.WriteString(fmt.Sprintf("  %s[+] MDE not detected%s\n", green, reset))
	}

	// Userland Hooks
	sb.WriteString(fmt.Sprintf("\n%s── Ntdll Userland Hooks (%d/%d hooked) ──%s\n",
		cyan, result.Summary.HookedFunctions, result.Summary.TotalHooks, reset))
	if result.Summary.HookedFunctions == 0 && result.Summary.TotalHooks > 0 {
		sb.WriteString(fmt.Sprintf("  %s[+] No userland hooks detected -- ntdll syscall stubs are clean%s\n", green, reset))
	}

	// Group hooks by category
	categories := []string{"memory", "process", "token", "file", "registry", "network"}
	for _, cat := range categories {
		var catHooks []HookInfo
		for _, h := range result.Hooks {
			if h.Category == cat && h.Hooked {
				catHooks = append(catHooks, h)
			}
		}
		if len(catHooks) == 0 {
			continue
		}
		sb.WriteString(fmt.Sprintf("\n  %s[%s]%s\n", yellow, strings.ToUpper(cat), reset))
		for _, h := range catHooks {
			sb.WriteString(fmt.Sprintf("  %s[!]%s %-35s %s%s%s  %s%s%s\n",
				red, reset, h.Function, red, h.HookType, reset, gray, h.OrigBytes, reset))
		}
	}

	// ASR Rules
	blocking := result.Summary.ASRBlocking
	auditing := result.Summary.ASRAuditing
	sb.WriteString(fmt.Sprintf("\n%s── ASR Rules (%d blocking, %d auditing) ──%s\n", cyan, blocking, auditing, reset))
	if len(result.ASRRules) == 0 {
		sb.WriteString(fmt.Sprintf("  %s[+] No ASR rules configured%s\n", green, reset))
	}
	for _, r := range result.ASRRules {
		stateColor := gray
		icon := "o"
		switch r.State {
		case "Block":
			stateColor = red
			icon = "[!]"
		case "Audit":
			stateColor = yellow
			icon = "[~]"
		case "Warn":
			stateColor = yellow
			icon = "[~]"
		}
		name := r.Name
		if len(name) > 55 {
			name = name[:52] + "..."
		}
		sb.WriteString(fmt.Sprintf("  %s%s%s %-55s %s[%s]%s\n",
			stateColor, icon, reset, name, stateColor, r.State, reset))
	}

	// AMSI Providers
	sb.WriteString(fmt.Sprintf("\n%s── AMSI Providers (%d registered) ──%s\n", cyan, len(result.AMSIProviders), reset))
	if len(result.AMSIProviders) == 0 {
		sb.WriteString(fmt.Sprintf("  %sNo AMSI providers found%s\n", gray, reset))
	}
	for _, p := range result.AMSIProviders {
		name := p.Name
		if name == "" {
			name = p.CLSID
		}
		sb.WriteString(fmt.Sprintf("  > %s%s%s\n", bold, name, reset))
		if p.Path != "" {
			sb.WriteString(fmt.Sprintf("    %s%s%s\n", gray, p.Path, reset))
		}
	}

	// Operational recommendations
	sb.WriteString(fmt.Sprintf("\n%s── Recommendations ──%s\n", cyan, reset))
	if result.MDE.Present && result.MDE.SenseRunning {
		sb.WriteString(fmt.Sprintf("  %s>%s MDE active: consider %suserland unhooking%s (direct syscalls) + %sSleep obfuscation%s\n",
			red, reset, bold, reset, bold, reset))
		sb.WriteString(fmt.Sprintf("  %s>%s Avoid: CreateRemoteThread, NtQueueApcThread (heavily monitored)\n", red, reset))
		sb.WriteString(fmt.Sprintf("  %s>%s Use: indirect syscalls, hardware breakpoint hooks, callback-based execution\n", yellow, reset))
	}
	if result.Summary.HookedFunctions > 0 {
		sb.WriteString(fmt.Sprintf("  %s>%s Hooked functions detected: use %sdirect/indirect syscalls%s to bypass\n",
			yellow, reset, bold, reset))
		sb.WriteString(fmt.Sprintf("  %s>%s Alternative: remap clean ntdll from disk (KnownDlls\\ntdll.dll)\n", yellow, reset))
	}
	if blocking > 0 {
		sb.WriteString(fmt.Sprintf("  %s>%s %d ASR rules blocking: adjust payload delivery accordingly\n", yellow, reset, blocking))
	}
	if result.Summary.RiskLevel == "LOW" {
		sb.WriteString(fmt.Sprintf("  %s[+]%s Low security posture -- standard signature bypass should suffice\n", green, reset))
	}

	return sb.String()
}
