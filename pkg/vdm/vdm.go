package vdm

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// SignatureEntry represents a single extracted Defender signature rule
type SignatureEntry struct {
	ThreatName string   // e.g. "HackTool:Win32/Mimikatz"
	Category   string   // snapshot version or legacy folder
	FileName   string   // source file within ExtractedDefender
	Patterns   [][]byte // raw byte patterns found in the rule
	Strings    []string // string patterns found in the rule
	MITRETech  string   // MITRE ATT&CK technique ID
	RuleType   string   // snapshot, lua, signature
	Lines      []string // raw rule lines for display
	Hash       string   // sha256 hash of the Lua script (from filename)
}

// Database holds all loaded ExtractedDefender signatures
type Database struct {
	Entries    []SignatureEntry
	Categories map[string]int
	TotalRules int
	BasePath   string
	Snapshots  []string
}

// MatchResult represents a match between binary content and a VDM signature
type MatchResult struct {
	Entry      SignatureEntry
	MatchType  string  // "string", "bytes"
	Offset     int64   // where in the binary the match was found (-1 if N/A)
	MatchedOn  string  // what specifically matched
	Confidence float64
}

// LoadDatabase loads extracted Defender signatures from a local ExtractedDefender clone.
// It supports both the snapshots/<version>/lua/ structure (primary) and
// legacy asr/lolbin/mitre/decompiled_unsorted directories (fallback).
func LoadDatabase(basePath string) (*Database, error) {
	db := &Database{
		BasePath:   basePath,
		Categories: make(map[string]int),
	}

	// ── Primary: snapshots/<version>/lua/ ──────────────────────────────
	snapshotsDir := filepath.Join(basePath, "snapshots")
	if info, err := os.Stat(snapshotsDir); err == nil && info.IsDir() {
		versions, err := os.ReadDir(snapshotsDir)
		if err == nil {
			for _, ver := range versions {
				if !ver.IsDir() {
					continue
				}
				luaDir := filepath.Join(snapshotsDir, ver.Name(), "lua")
				if _, err := os.Stat(luaDir); os.IsNotExist(err) {
					continue
				}

				entries, err := loadSnapshotLuaDir(luaDir, ver.Name())
				if err != nil {
					continue
				}

				db.Entries = append(db.Entries, entries...)
				catName := fmt.Sprintf("snapshot/%s", ver.Name())
				db.Categories[catName] = len(entries)
				db.Snapshots = append(db.Snapshots, ver.Name())
			}
		}
	}

	// ── Fallback: legacy directory layout ──────────────────────────────
	legacyDirs := []string{"asr", "lolbin", "mitre", "decompiled_unsorted"}
	for _, dir := range legacyDirs {
		dirPath := filepath.Join(basePath, dir)
		if _, err := os.Stat(dirPath); os.IsNotExist(err) {
			continue
		}

		_ = filepath.Walk(dirPath, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return err
			}
			entries, parseErr := parseLegacyFile(path, dir)
			if parseErr != nil {
				return nil
			}
			db.Entries = append(db.Entries, entries...)
			db.Categories[dir] += len(entries)
			return nil
		})
	}

	db.TotalRules = len(db.Entries)
	return db, nil
}

// ─── Snapshot loader ────────────────────────────────────────────────────────

// loadSnapshotLuaDir loads all signature entries from a snapshot's lua/ directory.
// Files are grouped by sha256 hash prefix into triplets:
//
//	<hash>.strings.json  -- extracted strings (primary)
//	<hash>.partial.lua   -- decompiled Lua source
//	<hash>.luac          -- compiled bytecode (skipped)
func loadSnapshotLuaDir(luaDir, version string) ([]SignatureEntry, error) {
	files, err := os.ReadDir(luaDir)
	if err != nil {
		return nil, err
	}

	// Collect unique hashes
	hashSet := make(map[string]bool)
	for _, f := range files {
		if f.IsDir() {
			continue
		}
		name := f.Name()
		for _, suffix := range []string{".strings.json", ".partial.lua", ".luac"} {
			if strings.HasSuffix(name, suffix) {
				hashSet[strings.TrimSuffix(name, suffix)] = true
				break
			}
		}
	}

	var entries []SignatureEntry
	for hash := range hashSet {
		entry := parseSnapshotEntry(luaDir, hash, version)
		if entry != nil {
			entries = append(entries, *entry)
		}
	}

	return entries, nil
}

// parseSnapshotEntry processes a single signature triplet.
func parseSnapshotEntry(luaDir, hash, version string) *SignatureEntry {
	entry := &SignatureEntry{
		Category: fmt.Sprintf("snapshot/%s", version),
		FileName: hash,
		RuleType: "snapshot",
		Hash:     hash,
	}

	// 1. Parse .strings.json -- primary source of string patterns
	stringsPath := filepath.Join(luaDir, hash+".strings.json")
	if data, err := os.ReadFile(stringsPath); err == nil {
		parseStringsJSON(data, entry)
	}

	// 2. Parse .partial.lua -- threat names and additional context
	partialPath := filepath.Join(luaDir, hash+".partial.lua")
	if data, err := os.ReadFile(partialPath); err == nil {
		parseLuaSource(string(data), entry)
	}

	// Skip .luac (compiled bytecode, not useful for text matching)

	// Only keep entries that have extractable content
	if entry.ThreatName == "" && len(entry.Strings) == 0 && len(entry.Patterns) == 0 {
		return nil
	}

	return entry
}

// parseStringsJSON extracts strings from a .strings.json file.
// Handles multiple formats: JSON array, or JSON object with known keys.
func parseStringsJSON(data []byte, entry *SignatureEntry) {
	// Try JSON array first: ["str1", "str2", ...]
	var strArray []string
	if err := json.Unmarshal(data, &strArray); err == nil {
		for _, s := range strArray {
			s = strings.TrimSpace(s)
			if len(s) < 4 || isLuaKeyword(s) {
				continue
			}
			// Check if it looks like a threat name
			if looksLikeThreatName(s) {
				if entry.ThreatName == "" {
					entry.ThreatName = s
				}
			} else {
				entry.Strings = append(entry.Strings, s)
			}
		}
		return
	}

	// Try JSON object with various known keys
	var objMap map[string]interface{}
	if err := json.Unmarshal(data, &objMap); err == nil {
		for _, key := range []string{"strings", "Strings", "data", "patterns", "values"} {
			if val, ok := objMap[key]; ok {
				if arr, ok := val.([]interface{}); ok {
					for _, item := range arr {
						if s, ok := item.(string); ok {
							s = strings.TrimSpace(s)
							if len(s) >= 4 && !isLuaKeyword(s) {
								if looksLikeThreatName(s) {
									if entry.ThreatName == "" {
										entry.ThreatName = s
									}
								} else {
									entry.Strings = append(entry.Strings, s)
								}
							}
						}
					}
				}
			}
		}
		// Look for threat name in dedicated fields
		for _, key := range []string{"threat_name", "ThreatName", "name", "threat"} {
			if val, ok := objMap[key]; ok {
				if s, ok := val.(string); ok && s != "" {
					entry.ThreatName = s
				}
			}
		}
	}
}

// parseLuaSource extracts threat names and patterns from decompiled Lua source.
func parseLuaSource(source string, entry *SignatureEntry) {
	lines := strings.Split(source, "\n")
	entry.Lines = lines

	for _, line := range lines {
		// Extract threat names from Lua function calls
		if strings.Contains(line, "ThreatName") || strings.Contains(line, "threat_name") ||
			strings.Contains(line, "SetThreat") || strings.Contains(line, "MpThreat") ||
			strings.Contains(line, "MpCommon.SetAttribute") {
			if name := extractQuotedString(line); name != "" {
				if strings.Contains(name, ":") || strings.Contains(name, "/") || strings.Contains(name, "!") {
					entry.ThreatName = name
				}
			}
		}

		// Extract hex patterns
		if hexPattern := extractHexPattern(line); hexPattern != nil {
			entry.Patterns = append(entry.Patterns, hexPattern)
		}
	}

	// If no threat name from code, scan strings
	if entry.ThreatName == "" {
		for _, s := range entry.Strings {
			if looksLikeThreatName(s) {
				entry.ThreatName = s
				break
			}
		}
	}

	// Extract MITRE technique from Lua source
	if entry.MITRETech == "" {
		for _, line := range lines {
			if m := mitreRegex.FindStringSubmatch(line); len(m) >= 2 {
				tech := "T" + m[1]
				if len(m) >= 3 && m[2] != "" {
					tech += "." + m[2]
				}
				entry.MITRETech = tech
				break
			}
		}
	}
}

// ─── Legacy file parser ────────────────────────────────────────────────────

// parseLegacyFile extracts signature entries from asr/lolbin/mitre/decompiled_unsorted files.
func parseLegacyFile(path, category string) ([]SignatureEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var entries []SignatureEntry
	var currentEntry *SignatureEntry
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)

	fileName := filepath.Base(path)
	ext := strings.ToLower(filepath.Ext(path))

	switch ext {
	case ".lua", ".luac":
		entry := SignatureEntry{
			Category: category,
			FileName: fileName,
			RuleType: "lua",
		}

		for scanner.Scan() {
			line := scanner.Text()
			entry.Lines = append(entry.Lines, line)

			if strings.Contains(line, "ThreatName") || strings.Contains(line, "threat_name") {
				if name := extractQuotedString(line); name != "" {
					entry.ThreatName = name
				}
			}

			if strings.Contains(line, "\"") {
				for _, s := range extractAllQuotedStrings(line) {
					if len(s) >= 4 && !isLuaKeyword(s) {
						entry.Strings = append(entry.Strings, s)
					}
				}
			}

			if hexPattern := extractHexPattern(line); hexPattern != nil {
				entry.Patterns = append(entry.Patterns, hexPattern)
			}
		}

		if category == "mitre" {
			entry.MITRETech = extractMITREFromPath(path)
		}

		if entry.ThreatName != "" || len(entry.Strings) > 0 || len(entry.Patterns) > 0 {
			entries = append(entries, entry)
		}

	case ".json":
		// Handle .strings.json in legacy dirs
		data, err := os.ReadFile(path)
		if err == nil {
			entry := SignatureEntry{
				Category: category,
				FileName: fileName,
				RuleType: "json",
			}
			parseStringsJSON(data, &entry)
			if entry.ThreatName != "" || len(entry.Strings) > 0 {
				entries = append(entries, entry)
			}
		}

	default:
		for scanner.Scan() {
			line := scanner.Text()
			trimmed := strings.TrimSpace(line)

			if strings.Contains(trimmed, "Threat BEGIN") || strings.Contains(trimmed, "THREAT_BEGIN") {
				currentEntry = &SignatureEntry{
					Category: category,
					FileName: fileName,
					RuleType: "signature",
				}
				continue
			}

			if currentEntry != nil {
				currentEntry.Lines = append(currentEntry.Lines, line)

				if strings.Contains(trimmed, "ThreatName") || strings.Contains(trimmed, "threat_name") ||
					strings.HasPrefix(trimmed, "!") || strings.HasPrefix(trimmed, "Trojan") ||
					strings.HasPrefix(trimmed, "HackTool") || strings.HasPrefix(trimmed, "Backdoor") ||
					strings.HasPrefix(trimmed, "Exploit") {
					if currentEntry.ThreatName == "" {
						currentEntry.ThreatName = cleanThreatName(trimmed)
					}
				}

				for _, s := range extractAllQuotedStrings(trimmed) {
					if len(s) >= 4 {
						currentEntry.Strings = append(currentEntry.Strings, s)
					}
				}

				if hexPattern := extractHexPattern(trimmed); hexPattern != nil {
					currentEntry.Patterns = append(currentEntry.Patterns, hexPattern)
				}

				if strings.Contains(trimmed, "Threat END") || strings.Contains(trimmed, "THREAT_END") {
					if category == "mitre" {
						currentEntry.MITRETech = extractMITREFromPath(path)
					}
					entries = append(entries, *currentEntry)
					currentEntry = nil
				}
			}
		}

		if currentEntry != nil && (currentEntry.ThreatName != "" || len(currentEntry.Strings) > 0) {
			entries = append(entries, *currentEntry)
		}
	}

	return entries, scanner.Err()
}

// ─── Search functions ───────────────────────────────────────────────────────

// SearchBinary checks binary content against the loaded signature database.
// It deduplicates patterns globally and uses bytes.Index (SIMD-optimized)
// instead of naive byte comparison. This brings search from O(patterns*n*m)
// down to O(unique_patterns*n) with hardware-accelerated scanning.
func (db *Database) SearchBinary(data []byte) []MatchResult {
	// Phase 1: build deduplicated pattern -> entry index maps.
	// Many rules share the same strings; searching once per unique pattern
	// avoids redundant scans over the 1-2 MB binary.
	stringToEntries := make(map[string][]int)
	hexToEntries := make(map[string][]int)

	for i, entry := range db.Entries {
		for _, s := range entry.Strings {
			if len(s) >= 6 { // skip very short strings (noise)
				stringToEntries[s] = append(stringToEntries[s], i)
			}
		}
		for _, p := range entry.Patterns {
			if len(p) >= 4 {
				key := hex.EncodeToString(p)
				hexToEntries[key] = append(hexToEntries[key], i)
			}
		}
	}

	var results []MatchResult
	seen := make(map[string]bool)

	// Phase 2: search each unique string pattern once using bytes.Index
	for pattern, entryIdxs := range stringToEntries {
		idx := bytes.Index(data, []byte(pattern))
		if idx < 0 {
			continue
		}
		for _, ei := range entryIdxs {
			entry := db.Entries[ei]
			key := fmt.Sprintf("%d:%s", ei, pattern)
			if !seen[key] {
				seen[key] = true
				results = append(results, MatchResult{
					Entry:      entry,
					MatchType:  "string",
					Offset:     int64(idx),
					MatchedOn:  pattern,
					Confidence: 0.7,
				})
			}
		}
	}

	// Phase 3: search each unique byte pattern once
	for hexStr, entryIdxs := range hexToEntries {
		pattern, err := hex.DecodeString(hexStr)
		if err != nil {
			continue
		}
		idx := bytes.Index(data, pattern)
		if idx < 0 {
			continue
		}
		for _, ei := range entryIdxs {
			entry := db.Entries[ei]
			key := fmt.Sprintf("%d:hex:%s", ei, hexStr)
			if !seen[key] {
				seen[key] = true
				results = append(results, MatchResult{
					Entry:      entry,
					MatchType:  "bytes",
					Offset:     int64(idx),
					MatchedOn:  hexStr,
					Confidence: 0.9,
				})
			}
		}
	}

	sort.Slice(results, func(i, j int) bool {
		return results[i].Confidence > results[j].Confidence
	})

	return results
}

// SearchByThreatName finds all entries matching a threat family name
func (db *Database) SearchByThreatName(query string) []SignatureEntry {
	query = strings.ToLower(query)
	var matches []SignatureEntry
	for _, e := range db.Entries {
		if strings.Contains(strings.ToLower(e.ThreatName), query) {
			matches = append(matches, e)
		}
		// Also search in strings for threat name patterns
		if e.ThreatName == "" {
			for _, s := range e.Strings {
				if strings.Contains(strings.ToLower(s), query) {
					matches = append(matches, e)
					break
				}
			}
		}
	}
	return matches
}

// SearchByMITRE finds all entries tagged with a specific MITRE technique
func (db *Database) SearchByMITRE(technique string) []SignatureEntry {
	technique = strings.ToUpper(technique)
	var matches []SignatureEntry
	for _, e := range db.Entries {
		if strings.Contains(strings.ToUpper(e.MITRETech), technique) {
			matches = append(matches, e)
		}
	}
	return matches
}

// ─── Helpers ────────────────────────────────────────────────────────────────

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

var hexRegex = regexp.MustCompile(`(?:0x)?([0-9a-fA-F]{8,})`)
var quotedRegex = regexp.MustCompile(`"([^"]+)"`)
var mitreRegex = regexp.MustCompile(`[Tt](\d{4})(?:[._](\d{3}))?`)

func extractHexPattern(line string) []byte {
	matches := hexRegex.FindStringSubmatch(line)
	if len(matches) < 2 {
		return nil
	}
	hexStr := matches[1]
	if len(hexStr)%2 != 0 {
		hexStr = hexStr[:len(hexStr)-1]
	}
	decoded, err := hex.DecodeString(hexStr)
	if err != nil {
		return nil
	}
	if len(decoded) < 4 {
		return nil
	}
	return decoded
}

func extractQuotedString(line string) string {
	m := quotedRegex.FindStringSubmatch(line)
	if len(m) >= 2 {
		return m[1]
	}
	return ""
}

func extractAllQuotedStrings(line string) []string {
	matches := quotedRegex.FindAllStringSubmatch(line, -1)
	var result []string
	for _, m := range matches {
		if len(m) >= 2 {
			result = append(result, m[1])
		}
	}
	return result
}

func extractMITREFromPath(path string) string {
	m := mitreRegex.FindStringSubmatch(filepath.Base(path))
	if len(m) >= 2 {
		tech := "T" + m[1]
		if len(m) >= 3 && m[2] != "" {
			tech += "." + m[2]
		}
		return tech
	}
	m = mitreRegex.FindStringSubmatch(filepath.Dir(path))
	if len(m) >= 2 {
		tech := "T" + m[1]
		if len(m) >= 3 && m[2] != "" {
			tech += "." + m[2]
		}
		return tech
	}
	return ""
}

func cleanThreatName(s string) string {
	s = strings.TrimSpace(s)
	for _, prefix := range []string{"- Malware name:", "ThreatName:", "threat_name ="} {
		s = strings.TrimPrefix(s, prefix)
	}
	s = strings.TrimSpace(s)
	s = strings.Trim(s, "\"'")
	return s
}

func isLuaKeyword(s string) bool {
	lower := strings.ToLower(s)
	keywords := map[string]bool{
		"then": true, "else": true, "end": true, "local": true,
		"function": true, "return": true, "true": true, "false": true,
		"nil": true, "and": true, "or": true, "not": true,
		"if": true, "for": true, "while": true, "do": true,
		"repeat": true, "until": true, "break": true, "in": true,
		"table": true, "string": true, "math": true, "require": true,
		"print": true, "type": true, "next": true, "pairs": true,
		"ipairs": true, "tostring": true, "tonumber": true, "error": true,
		"pcall": true, "select": true, "unpack": true, "rawget": true,
		"rawset": true, "setmetatable": true, "getmetatable": true,
	}
	if keywords[lower] {
		return true
	}
	// Also skip common Defender Lua API names that appear everywhere
	noise := map[string]bool{
		"mpcommon": true, "mpthreat": true, "mpattribute": true,
		"getfilename": true, "bmparam": true, "threatid": true,
		"logthreat": true, "sigseq": true, "macroman": true,
		"obfuscation": true, "trigger": true, "this_sigattrlog": true,
		"pefileattributes": true, "unknown": true,
	}
	return noise[lower]
}

func looksLikeThreatName(s string) bool {
	prefixes := []string{
		"Trojan:", "HackTool:", "Backdoor:", "Exploit:", "Ransom:",
		"TrojanDownloader:", "TrojanDropper:", "Worm:", "Virus:",
		"TrojanSpy:", "PWS:", "VirTool:", "Behavior:", "Program:",
		"PUA:", "Misleading:", "BrowserModifier:", "Adware:",
		"MonitoringTool:", "RemoteAccess:", "Riskware:", "SoftwareBundler:",
	}
	for _, prefix := range prefixes {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

// ─── Output formatting ─────────────────────────────────────────────────────

// Summary returns a formatted summary of the database contents
func Summary(db *Database) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("  Loaded %d signature rules from %s\n", db.TotalRules, db.BasePath))

	if len(db.Snapshots) > 0 {
		sb.WriteString(fmt.Sprintf("  Snapshots: %s\n", strings.Join(db.Snapshots, ", ")))
	}

	sb.WriteString("  Categories:\n")

	var cats []string
	for cat := range db.Categories {
		cats = append(cats, cat)
	}
	sort.Strings(cats)

	for _, cat := range cats {
		sb.WriteString(fmt.Sprintf("    %-30s %d rules\n", cat, db.Categories[cat]))
	}
	return sb.String()
}

// FormatMatches returns a formatted report of match results
func FormatMatches(matches []MatchResult) string {
	if len(matches) == 0 {
		return "  No matches found in ExtractedDefender database.\n"
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("  Found %d matches in ExtractedDefender database:\n\n", len(matches)))

	for i, m := range matches {
		if i >= 20 {
			sb.WriteString(fmt.Sprintf("  ... and %d more matches\n", len(matches)-20))
			break
		}

		threatDisplay := m.Entry.ThreatName
		if threatDisplay == "" {
			threatDisplay = "(unnamed rule)"
		}

		sb.WriteString(fmt.Sprintf("  [%d] %s\n", i+1, threatDisplay))
		sb.WriteString(fmt.Sprintf("      Category:   %s\n", m.Entry.Category))
		sb.WriteString(fmt.Sprintf("      Match type:  %s\n", m.MatchType))
		sb.WriteString(fmt.Sprintf("      Matched on:  %s\n", truncate(m.MatchedOn, 60)))
		if m.Offset >= 0 {
			sb.WriteString(fmt.Sprintf("      Offset:      0x%08X\n", m.Offset))
		}
		sb.WriteString(fmt.Sprintf("      Confidence:  %.0f%%\n", m.Confidence*100))
		if m.Entry.MITRETech != "" {
			sb.WriteString(fmt.Sprintf("      MITRE:       %s\n", m.Entry.MITRETech))
		}
		sb.WriteString(fmt.Sprintf("      Rule hash:   %s\n\n", truncate(m.Entry.Hash, 16)))
	}

	return sb.String()
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}
