package analyzer

import (
	"fmt"
	"strings"

	"github.com/othmane/sigcheck/pkg/splitter"
)

// SignatureType classifies what kind of detection was triggered
type SignatureType int

const (
	SigUnknown SignatureType = iota
	SigStringMatch           // Plain string in .rdata/.data
	SigImportTable           // Suspicious import combination
	SigCodePattern           // Byte pattern in .text
	SigDataPattern           // Binary pattern in .data (no readable strings)
	SigResourceMatch         // Something in .rsrc
	SigHeaderAnomaly         // PE header manipulation detected
	SigCertificate           // Signature/certificate-based detection
)

func (s SignatureType) String() string {
	switch s {
	case SigStringMatch:
		return "STRING_MATCH"
	case SigImportTable:
		return "IMPORT_TABLE"
	case SigCodePattern:
		return "CODE_PATTERN"
	case SigDataPattern:
		return "DATA_PATTERN"
	case SigResourceMatch:
		return "RESOURCE"
	case SigHeaderAnomaly:
		return "HEADER_ANOMALY"
	case SigCertificate:
		return "CERTIFICATE"
	default:
		return "UNKNOWN"
	}
}

// Analysis provides detailed insight into a match
type Analysis struct {
	Match         splitter.Match
	SigType       SignatureType
	Confidence    float64 // 0.0 - 1.0
	Suggestion    string  // What to do to evade
	RelatedAPIs   []string
}

// Analyze performs deep analysis on splitter results
func Analyze(result *splitter.Result) []Analysis {
	var analyses []Analysis

	for _, match := range result.Matches {
		a := Analysis{Match: match}

		// Classify the signature type based on context
		a.SigType = classifySignature(match, result)
		a.Confidence = calculateConfidence(match)
		a.Suggestion = suggestEvasion(a.SigType, match)
		a.RelatedAPIs = findRelatedAPIs(match)

		analyses = append(analyses, a)
	}

	return analyses
}

func classifySignature(match splitter.Match, result *splitter.Result) SignatureType {
	section := strings.ToLower(match.Section)

	switch {
	case section == ".rdata" || section == ".data":
		if len(match.Context.NearbyStrings) > 0 {
			return SigStringMatch
		}
		// Binary data pattern (structs, tables, initialized data) — no readable strings nearby
		return SigDataPattern

	case section == ".text":
		// Code section — likely a byte pattern or opcode sequence
		if len(match.Context.Imports) > 0 {
			// Near imports = suspicious API usage pattern
			return SigImportTable
		}
		return SigCodePattern

	case section == ".rsrc":
		return SigResourceMatch

	case match.Section == "":
		// In PE headers
		if match.Offset < 0x200 {
			return SigHeaderAnomaly
		}
		return SigUnknown

	default:
		return SigUnknown
	}
}

func calculateConfidence(match splitter.Match) float64 {
	// Confidence based on how narrow we isolated the match
	if match.Length <= 64 {
		return 0.95
	} else if match.Length <= 256 {
		return 0.80
	} else if match.Length <= 1024 {
		return 0.60
	}
	return 0.40
}

func suggestEvasion(sigType SignatureType, match splitter.Match) string {
	switch sigType {
	case SigStringMatch:
		return "Encode/encrypt the flagged strings, or replace with dynamic resolution (e.g., XOR-decode at runtime)"

	case SigImportTable:
		apis := strings.Join(match.Context.Imports, ", ")
		return fmt.Sprintf("Use dynamic API resolution (GetProcAddress) instead of static imports for: %s", apis)

	case SigCodePattern:
		return "Modify instruction ordering, insert junk code/NOPs, or use a different compiler/optimization level"

	case SigDataPattern:
		return "XOR-encode or encrypt the data section content, modify struct layouts, or pad/reorder initialized data"

	case SigResourceMatch:
		return "Strip or modify the resource section, change manifest or version info"

	case SigHeaderAnomaly:
		return "Modify PE header fields (TimeDateStamp, section names, optional header values)"

	case SigCertificate:
		return "Re-sign with a different certificate or strip the existing signature"

	default:
		return "Manual analysis recommended -- try zeroing specific byte ranges to narrow down"
	}
}

// findRelatedAPIs identifies suspicious Windows APIs near the flagged region
var suspiciousAPIs = []string{
	"VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx",
	"WriteProcessMemory", "ReadProcessMemory",
	"CreateRemoteThread", "CreateRemoteThreadEx",
	"NtCreateThreadEx", "RtlCreateUserThread",
	"OpenProcess", "OpenThread",
	"QueueUserAPC", "NtQueueApcThread",
	"SetThreadContext", "GetThreadContext",
	"ResumeThread", "SuspendThread",
	"LoadLibraryA", "LoadLibraryW", "LoadLibraryExA",
	"GetProcAddress", "GetModuleHandleA",
	"CreateProcessA", "CreateProcessW",
	"WinExec", "ShellExecuteA", "ShellExecuteW",
	"InternetOpenA", "InternetConnectA", "HttpOpenRequestA",
	"URLDownloadToFileA", "URLDownloadToFileW",
	"WinHttpOpen", "WinHttpConnect",
	"CryptEncrypt", "CryptDecrypt",
	"RegSetValueExA", "RegCreateKeyExA",
	"AdjustTokenPrivileges", "LookupPrivilegeValueA",
	"MiniDumpWriteDump",
	"AmsiScanBuffer", "AmsiInitialize",
	"EtwEventWrite", "NtTraceEvent",
}

func findRelatedAPIs(match splitter.Match) []string {
	var found []string

	// Check nearby strings against known suspicious APIs
	for _, s := range match.Context.NearbyStrings {
		for _, api := range suspiciousAPIs {
			if strings.Contains(s, api) {
				found = append(found, api)
			}
		}
	}

	// Check imports
	for _, imp := range match.Context.Imports {
		for _, api := range suspiciousAPIs {
			if strings.Contains(imp, api) {
				found = append(found, api)
			}
		}
	}

	return deduplicate(found)
}

func deduplicate(items []string) []string {
	seen := map[string]bool{}
	result := []string{}
	for _, item := range items {
		if !seen[item] {
			seen[item] = true
			result = append(result, item)
		}
	}
	return result
}
