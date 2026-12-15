package scriptscan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/othmane/sigcheck/pkg/scanner"
)

// ScriptMatch represents a flagged region in a script file
type ScriptMatch struct {
	StartLine  int    // 1-indexed
	EndLine    int    // 1-indexed, inclusive
	Content    string // The flagged line(s)
	ThreatName string
}

// Result holds the full script scan analysis
type Result struct {
	FilePath    string
	FileSize    int64
	TotalLines  int
	Detected    bool
	ThreatName  string
	Matches     []ScriptMatch
	ScanCount   int
	Lines       []string // All lines of the script for context display
}

// SupportedExtensions lists script types we can scan line-by-line
var SupportedExtensions = map[string]string{
	".ps1":  "PowerShell",
	".psm1": "PowerShell Module",
	".psd1": "PowerShell Data",
	".vbs":  "VBScript",
	".vba":  "VBA Macro",
	".bas":  "VBA Module",
	".js":   "JScript",
	".jse":  "JScript Encoded",
	".hta":  "HTML Application",
	".bat":  "Batch Script",
	".cmd":  "Command Script",
}

// IsSupported checks if a file extension is a supported script type
func IsSupported(filePath string) (string, bool) {
	ext := strings.ToLower(filepath.Ext(filePath))
	name, ok := SupportedExtensions[ext]
	return name, ok
}

// Scan performs knockout-based binary search on a script to find which lines
// trigger Defender detection. Instead of testing isolated line ranges,
// it blanks out sections while keeping the rest of the file intact.
// This preserves cross-line dependencies (function names + bodies, variable
// declarations + usage) that signatures rely on.
func Scan(ctx context.Context, filePath string, sc scanner.Scanner, tempDir string) (*Result, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read file: %w", err)
	}

	info, _ := os.Stat(filePath)
	lines := strings.Split(string(data), "\n")

	result := &Result{
		FilePath:   filePath,
		FileSize:   info.Size(),
		TotalLines: len(lines),
		Lines:      lines,
	}

	// Step 1: Scan the full file first
	verdict, err := sc.Scan(ctx, filePath)
	if err != nil {
		return nil, fmt.Errorf("initial scan failed: %w", err)
	}
	result.ScanCount++

	if !verdict.Detected {
		result.Detected = false
		return result, nil
	}

	result.Detected = true
	result.ThreatName = verdict.ThreatName

	// Step 2: Knockout-based search to isolate flagged lines
	flagged, scans, resolvedThreat := knockoutSearch(ctx, lines, sc, tempDir)
	result.ScanCount += scans

	// If initial scan couldn't get the threat name (e.g. MpCmdRun error 0x80508023
	// when Defender has a real-time lock), use the name from knockout scans
	if result.ThreatName == "Unknown" && resolvedThreat != "" {
		result.ThreatName = resolvedThreat
	}

	// Step 3: Convert flagged line indices to ScriptMatch entries
	result.Matches = buildMatches(flagged, lines, result.ThreatName)

	return result, nil
}

// knockoutSearch identifies which lines are needed for detection by blanking
// out sections of the file. If blanking a section still triggers detection,
// those lines are NOT part of the signature. If blanking removes the detection,
// those lines ARE needed.
func knockoutSearch(ctx context.Context, lines []string, sc scanner.Scanner, tempDir string) ([]int, int, string) {
	n := len(lines)
	if n == 0 {
		return nil, 0, ""
	}

	// Track which lines are "needed" for detection
	needed := make([]bool, n)
	for i := range needed {
		needed[i] = true // Start assuming all lines are needed
	}

	scans := 0
	threatName := "" // Capture threat name from knockout scans

	// Phase 1: Progressive halving — knock out large blocks to find which
	// halves of the file contain signature-relevant lines
	chunkSize := n / 2
	if chunkSize < 1 {
		chunkSize = 1
	}

	firstRound := true

	for chunkSize >= 1 {
		for start := 0; start < n; start += chunkSize {
			end := start + chunkSize
			if end > n {
				end = n
			}

			// Skip if this chunk is already entirely blanked
			anyNeeded := false
			for i := start; i < end; i++ {
				if needed[i] {
					anyNeeded = true
					break
				}
			}
			if !anyNeeded {
				continue
			}

			// Build file with this chunk blanked out
			content := buildKnockoutContent(lines, needed, start, end)
			tmpFile := filepath.Join(tempDir, fmt.Sprintf("ko-%d-%d.tmp", start, end))
			if err := os.WriteFile(tmpFile, []byte(content), 0644); err != nil {
				continue
			}

			verdict, err := sc.Scan(ctx, tmpFile)
			os.Remove(tmpFile)
			scans++

			if err != nil {
				continue
			}

			if verdict.Detected {
				// Still detected without these lines — they're NOT needed
				for i := start; i < end; i++ {
					needed[i] = false
				}
				// Capture threat name from knockout scan if we don't have one yet
				if threatName == "" && verdict.ThreatName != "" && verdict.ThreatName != "Unknown" {
					threatName = verdict.ThreatName
				}
			}
			// If NOT detected, these lines ARE needed — keep them marked
		}

		// Early exit: after first round (n/2 chunks), if both halves are still
		// needed, it's a broad/fuzzy signature covering the whole file.
		// No point running 600+ more scans that will all say "needed".
		if firstRound {
			firstRound = false
			neededCount := 0
			for _, v := range needed {
				if v {
					neededCount++
				}
			}
			if neededCount*100/n > 80 {
				// Broad signature — return all needed lines immediately
				var flagged []int
				for i, v := range needed {
					if v {
						flagged = append(flagged, i)
					}
				}
				return flagged, scans, threatName
			}
		}

		// Halve the chunk size
		if chunkSize <= 1 {
			break
		}
		chunkSize /= 2
	}

	// Phase 2: Line-by-line elimination on remaining needed lines
	// Try removing each needed line individually
	neededIndices := []int{}
	for i, v := range needed {
		if v {
			neededIndices = append(neededIndices, i)
		}
	}

	// Line-by-line elimination on remaining candidates
	if len(neededIndices) > 0 {
		for _, idx := range neededIndices {
			// Try blanking just this one line
			content := buildKnockoutContentSingle(lines, needed, idx)
			tmpFile := filepath.Join(tempDir, fmt.Sprintf("ko-line-%d.tmp", idx))
			if err := os.WriteFile(tmpFile, []byte(content), 0644); err != nil {
				continue
			}

			verdict, err := sc.Scan(ctx, tmpFile)
			os.Remove(tmpFile)
			scans++

			if err != nil {
				continue
			}

			if verdict.Detected {
				// Still detected without this line — not needed
				needed[idx] = false
				if threatName == "" && verdict.ThreatName != "" && verdict.ThreatName != "Unknown" {
					threatName = verdict.ThreatName
				}
			}
		}
	}

	// Collect final needed line indices (0-indexed)
	var flagged []int
	for i, v := range needed {
		if v {
			flagged = append(flagged, i)
		}
	}

	return flagged, scans, threatName
}

// buildKnockoutContent creates the file content with lines[start:end] blanked
// out (replaced with empty lines to preserve line numbering), but only for
// lines that are still marked as needed
func buildKnockoutContent(lines []string, needed []bool, blankStart, blankEnd int) string {
	var parts []string
	for i, line := range lines {
		if i >= blankStart && i < blankEnd && needed[i] {
			parts = append(parts, "") // Blank this line
		} else if !needed[i] {
			parts = append(parts, "") // Already eliminated
		} else {
			parts = append(parts, line)
		}
	}
	return strings.Join(parts, "\n")
}

// buildKnockoutContentSingle creates the file content with a single line blanked
func buildKnockoutContentSingle(lines []string, needed []bool, blankIdx int) string {
	var parts []string
	for i, line := range lines {
		if i == blankIdx {
			parts = append(parts, "") // Blank this specific line
		} else if !needed[i] {
			parts = append(parts, "") // Already eliminated
		} else {
			parts = append(parts, line)
		}
	}
	return strings.Join(parts, "\n")
}

// buildMatches converts a list of flagged line indices into grouped ScriptMatch entries
func buildMatches(flagged []int, lines []string, defaultThreat string) []ScriptMatch {
	if len(flagged) == 0 {
		return nil
	}

	var matches []ScriptMatch
	// Group consecutive flagged lines
	start := flagged[0]
	prev := flagged[0]

	for i := 1; i < len(flagged); i++ {
		if flagged[i] == prev+1 {
			// Consecutive — extend the group
			prev = flagged[i]
		} else {
			// Gap — close the current group, start a new one
			matches = append(matches, makeMatch(start, prev, lines, defaultThreat))
			start = flagged[i]
			prev = flagged[i]
		}
	}
	// Close the last group
	matches = append(matches, makeMatch(start, prev, lines, defaultThreat))

	return matches
}

func makeMatch(start, end int, lines []string, threat string) ScriptMatch {
	var contentLines []string
	for i := start; i <= end && i < len(lines); i++ {
		contentLines = append(contentLines, lines[i])
	}
	return ScriptMatch{
		StartLine:  start + 1, // Convert to 1-indexed
		EndLine:    end + 1,   // 1-indexed inclusive
		Content:    strings.Join(contentLines, "\n"),
		ThreatName: threat,
	}
}

// FormatResult produces the formatted output with line context
func FormatResult(r *Result) string {
	var sb strings.Builder

	if !r.Detected {
		sb.WriteString(fmt.Sprintf("  Status: CLEAN\n"))
		sb.WriteString(fmt.Sprintf("  No signatures detected in %d lines\n\n", r.TotalLines))
		return sb.String()
	}

	sb.WriteString(fmt.Sprintf("  Status: DETECTED (%s)\n", r.ThreatName))
	sb.WriteString(fmt.Sprintf("  Flagged regions: %d\n", len(r.Matches)))
	sb.WriteString(fmt.Sprintf("  Total scans: %d\n\n", r.ScanCount))

	// Check if this is a broad signature (>80% of lines flagged)
	totalFlagged := 0
	for _, m := range r.Matches {
		totalFlagged += m.EndLine - m.StartLine + 1
	}
	if r.TotalLines > 0 && totalFlagged*100/r.TotalLines > 80 {
		sb.WriteString("  [BROAD SIGNATURE] Detection depends on the entire file structure.\n")
		sb.WriteString("  Patching individual lines will not evade this signature.\n")
		sb.WriteString("  Consider: full rewrite, heavy obfuscation, or tool replacement.\n\n")
	}

	for i, m := range r.Matches {
		if m.StartLine == m.EndLine {
			sb.WriteString(fmt.Sprintf("  [SIG %d] Line %d flagged", i+1, m.StartLine))
		} else {
			sb.WriteString(fmt.Sprintf("  [SIG %d] Lines %d-%d flagged", i+1, m.StartLine, m.EndLine))
		}
		if m.ThreatName != "" && m.ThreatName != r.ThreatName {
			sb.WriteString(fmt.Sprintf(" (%s)", m.ThreatName))
		}
		sb.WriteString("\n\n")

		// Show context: 2 lines before, flagged lines, 2 lines after
		contextBefore := 2
		contextAfter := 2
		displayStart := m.StartLine - 1 - contextBefore // 0-indexed
		if displayStart < 0 {
			displayStart = 0
		}
		displayEnd := m.EndLine + contextAfter // 0-indexed exclusive
		if displayEnd > len(r.Lines) {
			displayEnd = len(r.Lines)
		}

		maxLineNumWidth := len(fmt.Sprintf("%d", displayEnd))

		for lineIdx := displayStart; lineIdx < displayEnd; lineIdx++ {
			lineNum := lineIdx + 1 // 1-indexed
			line := r.Lines[lineIdx]

			// Trim trailing \r for Windows line endings
			line = strings.TrimRight(line, "\r")

			// Truncate long lines for display
			displayLine := line
			if len(displayLine) > 120 {
				displayLine = displayLine[:117] + "..."
			}

			isFlagged := lineNum >= m.StartLine && lineNum <= m.EndLine

			if isFlagged {
				sb.WriteString(fmt.Sprintf("  > %*d | %s\n", maxLineNumWidth, lineNum, displayLine))
			} else {
				sb.WriteString(fmt.Sprintf("    %*d | %s\n", maxLineNumWidth, lineNum, displayLine))
			}
		}
		sb.WriteString("\n")
	}

	return sb.String()
}
