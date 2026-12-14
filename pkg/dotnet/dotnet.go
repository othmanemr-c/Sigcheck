package dotnet

import (
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"
)

// AssemblyInfo holds parsed .NET metadata
type AssemblyInfo struct {
	IsManaged      bool
	CLRVersion     string
	TargetFramework string
	EntryPoint     uint32
	Streams        []StreamHeader
	TypeDefs       []TypeDef
	MethodDefs     []MethodDef
	UserStrings    []UserString
	ModuleRefs     []string
	AssemblyRefs   []string
}

// StreamHeader describes a metadata stream
type StreamHeader struct {
	Offset uint32
	Size   uint32
	Name   string
}

// TypeDef represents a .NET type definition
type TypeDef struct {
	Name      string
	Namespace string
	Flags     uint32
	Methods   []int // indices into MethodDefs
}

// MethodDef represents a .NET method definition
type MethodDef struct {
	RVA       uint32
	ImplFlags uint16
	Flags     uint16
	Name      string
	Signature []byte
	ParamList uint16
}

// UserString represents a string from the #US heap
type UserString struct {
	Offset uint32
	Value  string
}

// AnalysisResult holds the .NET-specific analysis
type AnalysisResult struct {
	Assembly         *AssemblyInfo
	SuspiciousMethods []SuspiciousMethod
	SuspiciousStrings []SuspiciousString
	Indicators       []string
}

// SuspiciousMethod flags a method that likely triggers AV
type SuspiciousMethod struct {
	TypeName   string
	MethodName string
	RVA        uint32
	Reason     string
	Risk       string // "HIGH", "MEDIUM", "LOW"
}

// SuspiciousString flags a string from the #US heap
type SuspiciousString struct {
	Value  string
	Offset uint32
	Reason string
}

// Known suspicious .NET method/class patterns
var suspiciousPatterns = map[string]string{
	"DllImport":                   "P/Invoke — native API call",
	"VirtualAlloc":                "Memory allocation for shellcode",
	"VirtualProtect":              "Memory protection change (RWX)",
	"CreateThread":                "Thread creation (shellcode execution)",
	"CreateRemoteThread":          "Remote thread injection",
	"WriteProcessMemory":          "Process memory write (injection)",
	"ReadProcessMemory":           "Process memory read",
	"OpenProcess":                 "Process handle acquisition",
	"NtCreateThreadEx":            "Direct syscall thread creation",
	"NtAllocateVirtualMemory":     "Direct syscall memory allocation",
	"NtWriteVirtualMemory":        "Direct syscall memory write",
	"NtProtectVirtualMemory":      "Direct syscall protection change",
	"RtlMoveMemory":               "Memory copy (shellcode staging)",
	"Marshal.Copy":                "Managed-to-unmanaged memory copy",
	"GetProcAddress":              "Dynamic API resolution",
	"LoadLibrary":                 "Dynamic DLL loading",
	"AmsiScanBuffer":              "AMSI interaction (bypass attempt?)",
	"EtwEventWrite":               "ETW interaction (bypass attempt?)",
	"SetProcessDPIAware":          "Common shellcode runner marker",
	"FromBase64String":            "Base64 decode (payload staging)",
	"Convert.FromBase64":          "Base64 decode (payload staging)",
	"Encoding.Unicode.GetString":  "String decode (obfuscation)",
	"MemoryStream":                "In-memory stream (reflective load)",
	"Assembly.Load":               "Reflective assembly loading",
	"Activator.CreateInstance":     "Dynamic type instantiation",
	"Invoke":                      "Reflection invocation",
	"GetDelegateForFunctionPointer": "Function pointer delegate (shellcode)",
	"MiniDumpWriteDump":           "LSASS dump",
	"AdjustTokenPrivileges":       "Privilege escalation",
	"ImpersonateLoggedOnUser":     "Token impersonation",
	"LogonUser":                   "Credential use",
	"SetThreadToken":              "Thread token manipulation",
	"WaitForSingleObject":         "Synchronization (shellcode wait)",
	"QueueUserAPC":                "APC injection",
	"ResumeThread":                "Thread resume (hollowing)",
	"SuspendThread":               "Thread suspend (hollowing)",
	"NtUnmapViewOfSection":        "Section unmap (hollowing)",
	"ZwUnmapViewOfSection":        "Section unmap (hollowing)",
}

// Known suspicious string patterns in #US heap
var suspiciousStringPatterns = []struct {
	Contains string
	Reason   string
}{
	{"amsi.dll", "AMSI library reference"},
	{"AmsiUtils", "AMSI bypass target"},
	{"amsiInitFailed", "AMSI bypass field"},
	{"clrjit.dll", "JIT hooking"},
	{"kernel32", "Kernel32 P/Invoke"},
	{"ntdll", "NTDLL direct syscall"},
	{"advapi32", "Advapi32 P/Invoke"},
	{"powershell", "PowerShell invocation"},
	{"System.Management.Automation", "PowerShell automation"},
	{"Mimikatz", "Credential dumping tool"},
	{"Rubeus", "Kerberos abuse tool"},
	{"SharpHound", "BloodHound collector"},
	{"Seatbelt", "Enumeration tool"},
	{"SafetyKatz", "Safe Mimikatz variant"},
	{"SELECT * FROM", "WMI/SQL query"},
	{"Win32_", "WMI class reference"},
	{"COMSPEC", "Command shell reference"},
	{"cmd.exe", "Command shell"},
	{"powershell.exe", "PowerShell executable"},
	{"-enc ", "Encoded command flag"},
	{"-nop ", "No profile flag"},
	{"-w hidden", "Hidden window flag"},
	{"bypass", "Execution policy bypass"},
	{"IEX(", "Invoke-Expression"},
	{"Invoke-Expression", "PowerShell code execution"},
	{"Net.WebClient", "Download cradle"},
	{"DownloadString", "Download cradle"},
	{"DownloadData", "Download cradle"},
	{"Reflection.Assembly", "Reflective loading"},
	{"GetField(", "Reflection field access"},
	{"NonPublic", "Non-public reflection access"},
	{"TOKEN_", "Token manipulation constant"},
	{"SE_DEBUG", "Debug privilege"},
	{"PROCESS_ALL_ACCESS", "Full process access"},
	{"PAGE_EXECUTE", "Executable memory page"},
	{"MEM_COMMIT", "Memory commit flag"},
}

// Parse attempts to parse .NET metadata from a PE file
func Parse(data []byte) (*AssemblyInfo, error) {
	info := &AssemblyInfo{}

	if len(data) < 64 || data[0] != 'M' || data[1] != 'Z' {
		return nil, fmt.Errorf("not a valid PE file")
	}

	peOffset := binary.LittleEndian.Uint32(data[0x3C:0x40])
	if int(peOffset)+4 > len(data) {
		return nil, fmt.Errorf("invalid PE offset")
	}

	// Check PE signature
	if data[peOffset] != 'P' || data[peOffset+1] != 'E' {
		return nil, fmt.Errorf("invalid PE signature")
	}

	coffOffset := peOffset + 4
	optionalOffset := coffOffset + 20
	sizeOfOptionalHeader := binary.LittleEndian.Uint16(data[coffOffset+16 : coffOffset+18])

	if sizeOfOptionalHeader == 0 {
		return nil, fmt.Errorf("no optional header")
	}

	magic := binary.LittleEndian.Uint16(data[optionalOffset : optionalOffset+2])
	var clrDirOffset uint32

	switch magic {
	case 0x10B: // PE32
		if sizeOfOptionalHeader >= 208 {
			// CLR runtime header is data directory entry 14 (index 14)
			ddBase := optionalOffset + 96
			clrDirOffset = ddBase + 14*8
		}
	case 0x20B: // PE32+
		if sizeOfOptionalHeader >= 224 {
			ddBase := optionalOffset + 112
			clrDirOffset = ddBase + 14*8
		}
	default:
		return nil, fmt.Errorf("unknown PE magic: 0x%X", magic)
	}

	if clrDirOffset == 0 || int(clrDirOffset)+8 > len(data) {
		return nil, fmt.Errorf("no CLR data directory")
	}

	clrRVA := binary.LittleEndian.Uint32(data[clrDirOffset : clrDirOffset+4])
	clrSize := binary.LittleEndian.Uint32(data[clrDirOffset+4 : clrDirOffset+8])

	if clrRVA == 0 || clrSize == 0 {
		return nil, fmt.Errorf("not a .NET assembly (no CLR header)")
	}

	info.IsManaged = true

	// Parse section headers to convert RVA → file offset
	numberOfSections := binary.LittleEndian.Uint16(data[coffOffset+2 : coffOffset+4])
	sectionsOffset := optionalOffset + uint32(sizeOfOptionalHeader)

	type section struct {
		virtualAddress uint32
		virtualSize    uint32
		rawOffset      uint32
		rawSize        uint32
	}
	var sections []section
	for i := uint16(0); i < numberOfSections; i++ {
		off := sectionsOffset + uint32(i)*40
		if int(off)+40 > len(data) {
			break
		}
		s := section{
			virtualSize:    binary.LittleEndian.Uint32(data[off+8 : off+12]),
			virtualAddress: binary.LittleEndian.Uint32(data[off+12 : off+16]),
			rawSize:        binary.LittleEndian.Uint32(data[off+16 : off+20]),
			rawOffset:      binary.LittleEndian.Uint32(data[off+20 : off+24]),
		}
		sections = append(sections, s)
	}

	rvaToOffset := func(rva uint32) uint32 {
		for _, s := range sections {
			if rva >= s.virtualAddress && rva < s.virtualAddress+s.virtualSize {
				return rva - s.virtualAddress + s.rawOffset
			}
		}
		return 0
	}

	// Read CLR header
	clrFileOffset := rvaToOffset(clrRVA)
	if clrFileOffset == 0 || int(clrFileOffset)+72 > len(data) {
		return nil, fmt.Errorf("cannot locate CLR header in file")
	}

	majorVer := binary.LittleEndian.Uint16(data[clrFileOffset+4 : clrFileOffset+6])
	minorVer := binary.LittleEndian.Uint16(data[clrFileOffset+6 : clrFileOffset+8])
	info.CLRVersion = fmt.Sprintf("%d.%d", majorVer, minorVer)

	metadataRVA := binary.LittleEndian.Uint32(data[clrFileOffset+8 : clrFileOffset+12])
	info.EntryPoint = binary.LittleEndian.Uint32(data[clrFileOffset+20 : clrFileOffset+24])

	// Parse metadata root
	metaOffset := rvaToOffset(metadataRVA)
	if metaOffset == 0 || int(metaOffset)+20 > len(data) {
		return nil, fmt.Errorf("cannot locate metadata")
	}

	// Check magic "BSJB"
	if data[metaOffset] != 'B' || data[metaOffset+1] != 'S' || data[metaOffset+2] != 'J' || data[metaOffset+3] != 'B' {
		return nil, fmt.Errorf("invalid metadata signature")
	}

	// Version string length at offset +12
	versionLen := binary.LittleEndian.Uint32(data[metaOffset+12 : metaOffset+16])
	if int(metaOffset)+16+int(versionLen) > len(data) {
		return nil, fmt.Errorf("version string overflow")
	}
	info.TargetFramework = strings.TrimRight(string(data[metaOffset+16:metaOffset+16+versionLen]), "\x00")

	// Stream headers follow the version string (aligned to 4 bytes)
	streamBase := metaOffset + 16 + versionLen
	streamBase = (streamBase + 3) & ^uint32(3) // 4-byte align

	// Skip flags (2 bytes) and stream count (2 bytes)
	if int(streamBase)+4 > len(data) {
		return info, nil
	}
	numStreams := binary.LittleEndian.Uint16(data[streamBase+2 : streamBase+4])
	pos := streamBase + 4

	for i := uint16(0); i < numStreams; i++ {
		if int(pos)+8 > len(data) {
			break
		}
		sh := StreamHeader{
			Offset: binary.LittleEndian.Uint32(data[pos : pos+4]),
			Size:   binary.LittleEndian.Uint32(data[pos+4 : pos+8]),
		}
		pos += 8

		// Read null-terminated name (aligned to 4 bytes)
		nameStart := pos
		for int(pos) < len(data) && data[pos] != 0 {
			pos++
		}
		sh.Name = string(data[nameStart:pos])
		pos++ // skip null
		pos = (pos + 3) & ^uint32(3) // 4-byte align

		info.Streams = append(info.Streams, sh)

		// Extract #US (User Strings) heap
		if sh.Name == "#US" && sh.Size > 0 {
			usOffset := metaOffset + sh.Offset
			info.UserStrings = parseUserStrings(data, usOffset, sh.Size)
		}
	}

	return info, nil
}

// Analyze performs .NET-specific security analysis
func Analyze(data []byte) (*AnalysisResult, error) {
	assembly, err := Parse(data)
	if err != nil {
		return nil, err
	}

	result := &AnalysisResult{
		Assembly: assembly,
	}

	// Scan #US heap for suspicious strings
	for _, us := range assembly.UserStrings {
		for _, pattern := range suspiciousStringPatterns {
			if strings.Contains(strings.ToLower(us.Value), strings.ToLower(pattern.Contains)) {
				result.SuspiciousStrings = append(result.SuspiciousStrings, SuspiciousString{
					Value:  us.Value,
					Offset: us.Offset,
					Reason: pattern.Reason,
				})
				break
			}
		}
	}

	// Scan raw data for suspicious API patterns (DllImport attributes, method names)
	content := string(data)
	for pattern, reason := range suspiciousPatterns {
		if idx := strings.Index(content, pattern); idx >= 0 {
			result.SuspiciousMethods = append(result.SuspiciousMethods, SuspiciousMethod{
				MethodName: pattern,
				RVA:        0, // Would need full metadata table parsing
				Reason:     reason,
				Risk:       classifyRisk(pattern),
			})
		}
	}

	// Generate indicators
	if len(result.SuspiciousMethods) > 5 {
		result.Indicators = append(result.Indicators, "HIGH: Multiple suspicious P/Invoke patterns detected")
	}
	if hasPattern(result.SuspiciousMethods, "VirtualAlloc") && hasPattern(result.SuspiciousMethods, "CreateThread") {
		result.Indicators = append(result.Indicators, "HIGH: Classic shellcode runner pattern (VirtualAlloc + CreateThread)")
	}
	if hasPattern(result.SuspiciousMethods, "Assembly.Load") && hasPattern(result.SuspiciousMethods, "FromBase64String") {
		result.Indicators = append(result.Indicators, "HIGH: Reflective assembly loader pattern")
	}
	if hasPattern(result.SuspiciousMethods, "OpenProcess") && hasPattern(result.SuspiciousMethods, "WriteProcessMemory") {
		result.Indicators = append(result.Indicators, "HIGH: Process injection pattern")
	}
	if hasPattern(result.SuspiciousMethods, "MiniDumpWriteDump") {
		result.Indicators = append(result.Indicators, "CRITICAL: LSASS dumping capability")
	}
	if hasPattern(result.SuspiciousMethods, "AmsiScanBuffer") {
		result.Indicators = append(result.Indicators, "MEDIUM: AMSI interaction (possible bypass)")
	}
	if hasStringPattern(result.SuspiciousStrings, "amsiInitFailed") {
		result.Indicators = append(result.Indicators, "HIGH: Known AMSI bypass field reference")
	}

	return result, nil
}

// Summary returns a formatted summary of the .NET analysis
func Summary(r *AnalysisResult) string {
	var sb strings.Builder

	sb.WriteString("╔══════════════════════════════════════════════════════════╗\n")
	sb.WriteString("║            .NET ASSEMBLY ANALYSIS                       ║\n")
	sb.WriteString("╠══════════════════════════════════════════════════════════╣\n")

	if r.Assembly != nil {
		sb.WriteString(fmt.Sprintf("║ CLR Version:       %-36s ║\n", r.Assembly.CLRVersion))
		sb.WriteString(fmt.Sprintf("║ Target Framework:  %-36s ║\n", r.Assembly.TargetFramework))
		sb.WriteString(fmt.Sprintf("║ Entry Point Token: 0x%08X                            ║\n", r.Assembly.EntryPoint))
		sb.WriteString(fmt.Sprintf("║ Metadata Streams:  %-36d ║\n", len(r.Assembly.Streams)))
		sb.WriteString(fmt.Sprintf("║ User Strings:      %-36d ║\n", len(r.Assembly.UserStrings)))
	}

	if len(r.Indicators) > 0 {
		sb.WriteString("╠══════════════════════════════════════════════════════════╣\n")
		sb.WriteString("║ THREAT INDICATORS                                      ║\n")
		for _, ind := range r.Indicators {
			if len(ind) > 54 {
				ind = ind[:51] + "..."
			}
			sb.WriteString(fmt.Sprintf("║   %-53s ║\n", ind))
		}
	}

	if len(r.SuspiciousMethods) > 0 {
		sb.WriteString("╠══════════════════════════════════════════════════════════╣\n")
		sb.WriteString("║ SUSPICIOUS API REFERENCES                              ║\n")
		for _, m := range r.SuspiciousMethods {
			name := m.MethodName
			if len(name) > 30 {
				name = name[:27] + "..."
			}
			sb.WriteString(fmt.Sprintf("║   [%s] %-30s %s\n", m.Risk[:1], name, m.Reason))
		}
	}

	if len(r.SuspiciousStrings) > 0 {
		sb.WriteString("╠══════════════════════════════════════════════════════════╣\n")
		sb.WriteString("║ SUSPICIOUS STRINGS (#US HEAP)                          ║\n")
		shown := 0
		for _, s := range r.SuspiciousStrings {
			if shown >= 15 {
				sb.WriteString(fmt.Sprintf("║   ... and %d more\n", len(r.SuspiciousStrings)-shown))
				break
			}
			val := s.Value
			if len(val) > 40 {
				val = val[:37] + "..."
			}
			sb.WriteString(fmt.Sprintf("║   0x%04X: %-40s (%s)\n", s.Offset, val, s.Reason))
			shown++
		}
	}

	sb.WriteString("╚══════════════════════════════════════════════════════════╝\n")
	return sb.String()
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

func parseUserStrings(data []byte, offset, size uint32) []UserString {
	var strings []UserString
	pos := offset + 1 // first byte is 0x00

	end := offset + size
	if end > uint32(len(data)) {
		end = uint32(len(data))
	}

	for pos < end {
		// Read compressed length
		length, bytesRead := readCompressedUint(data, pos)
		if bytesRead == 0 || length == 0 {
			break
		}
		pos += uint32(bytesRead)

		if pos+length > end {
			break
		}

		// Decode UTF-16LE string (last byte is a flag, skip it)
		strLen := length
		if strLen > 0 {
			strLen-- // remove terminal byte
		}
		if strLen >= 2 {
			str := decodeUTF16(data[pos : pos+strLen])
			if len(str) > 0 {
				strings = append(strings, UserString{
					Offset: pos - offset,
					Value:  str,
				})
			}
		}

		pos += length
	}

	return strings
}

func readCompressedUint(data []byte, pos uint32) (uint32, int) {
	if int(pos) >= len(data) {
		return 0, 0
	}
	b := data[pos]
	if b&0x80 == 0 {
		return uint32(b), 1
	}
	if b&0xC0 == 0x80 {
		if int(pos)+2 > len(data) {
			return 0, 0
		}
		return (uint32(b&0x3F) << 8) | uint32(data[pos+1]), 2
	}
	if b&0xE0 == 0xC0 {
		if int(pos)+4 > len(data) {
			return 0, 0
		}
		return (uint32(b&0x1F) << 24) | (uint32(data[pos+1]) << 16) | (uint32(data[pos+2]) << 8) | uint32(data[pos+3]), 4
	}
	return 0, 0
}

func decodeUTF16(data []byte) string {
	if len(data)%2 != 0 {
		data = data[:len(data)-1]
	}
	u16 := make([]uint16, len(data)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(data[i*2 : i*2+2])
	}
	runes := utf16.Decode(u16)
	return string(runes)
}

func classifyRisk(pattern string) string {
	highRisk := map[string]bool{
		"VirtualAlloc": true, "VirtualProtect": true, "CreateRemoteThread": true,
		"WriteProcessMemory": true, "NtCreateThreadEx": true, "NtAllocateVirtualMemory": true,
		"MiniDumpWriteDump": true, "Assembly.Load": true, "GetDelegateForFunctionPointer": true,
		"QueueUserAPC": true, "NtUnmapViewOfSection": true, "ZwUnmapViewOfSection": true,
	}
	mediumRisk := map[string]bool{
		"CreateThread": true, "GetProcAddress": true, "LoadLibrary": true,
		"FromBase64String": true, "Marshal.Copy": true, "RtlMoveMemory": true,
		"AmsiScanBuffer": true, "EtwEventWrite": true, "OpenProcess": true,
		"AdjustTokenPrivileges": true, "ImpersonateLoggedOnUser": true,
	}

	if highRisk[pattern] {
		return "HIGH"
	}
	if mediumRisk[pattern] {
		return "MEDIUM"
	}
	return "LOW"
}

func hasPattern(methods []SuspiciousMethod, name string) bool {
	for _, m := range methods {
		if m.MethodName == name {
			return true
		}
	}
	return false
}

func hasStringPattern(strs []SuspiciousString, substr string) bool {
	for _, s := range strs {
		if strings.Contains(s.Value, substr) {
			return true
		}
	}
	return false
}
