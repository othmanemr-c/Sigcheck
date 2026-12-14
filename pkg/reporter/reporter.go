package reporter

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/othmane/sigcheck/pkg/splitter"
	"github.com/othmane/sigcheck/pkg/ui"
)

// Reporter interface for different output formats
type Reporter interface {
	Report(result *splitter.Result) error
}

// =============================================================================
// Console reporter — colored terminal output
// =============================================================================

type ConsoleReporter struct {
	Verbose bool
}

func (r *ConsoleReporter) Report(result *splitter.Result) error {
	// Header box
	fmt.Println(ui.SectionHeader("RESULTS"))

	// File info
	fmt.Println(ui.StatusLine("Target", result.FilePath))
	fmt.Println(ui.StatusLine("Size", fmt.Sprintf("%d bytes (%.2f KB)", result.FileSize, float64(result.FileSize)/1024)))
	fmt.Println(ui.StatusLine("Scans performed", fmt.Sprintf("%s%d%s", ui.BrightCyan, result.ScanCount, ui.Reset)))

	if result.PEInfo != nil {
		arch := "PE32 (32-bit)"
		if result.PEInfo.Is64Bit {
			arch = "PE32+ (64-bit)"
		}
		fmt.Println(ui.StatusLine("Format", arch))
		fmt.Println(ui.StatusLine("Sections", fmt.Sprintf("%d", len(result.PEInfo.Sections))))
	}

	fmt.Println()

	if !result.Detected {
		fmt.Println(ui.Clean("No signatures detected -- file is CLEAN"))
		return nil
	}

	fmt.Println(ui.Detected(fmt.Sprintf("%d signature(s) found", len(result.Matches))))
	fmt.Println()

	for i, match := range result.Matches {
		// Match header
		fmt.Printf("  %s┌─ Signature #%d %s%s\n",
			ui.BrightRed, i+1,
			strings.Repeat("─", 42),
			ui.Reset)

		// Core info with colors
		fmt.Printf("  %s│%s %sOffset:%s     %s0x%08X%s (%d)\n",
			ui.BrightRed, ui.Reset,
			ui.Gray, ui.Reset,
			ui.BrightYellow, match.Offset, ui.Reset, match.Offset)

		fmt.Printf("  %s│%s %sLength:%s     %s%d bytes%s\n",
			ui.BrightRed, ui.Reset,
			ui.Gray, ui.Reset,
			ui.BrightCyan, match.Length, ui.Reset)

		if match.Section != "" {
			fmt.Printf("  %s│%s %sSection:%s    %s%s%s\n",
				ui.BrightRed, ui.Reset,
				ui.Gray, ui.Reset,
				ui.Cyan+ui.Bold, match.Section, ui.Reset)
		}

		if match.ThreatName != "" {
			fmt.Printf("  %s│%s %sThreat:%s     %s%s%s\n",
				ui.BrightRed, ui.Reset,
				ui.Gray, ui.Reset,
				ui.BrightRed+ui.Bold, match.ThreatName, ui.Reset)
		}

		if match.Context.Description != "" {
			fmt.Printf("  %s│%s %sLocation:%s   %s\n",
				ui.BrightRed, ui.Reset,
				ui.Gray, ui.Reset,
				match.Context.Description)
		}

		if match.Context.RVA != 0 {
			fmt.Printf("  %s│%s %sRVA:%s        %s0x%08X%s\n",
				ui.BrightRed, ui.Reset,
				ui.Gray, ui.Reset,
				ui.Yellow, match.Context.RVA, ui.Reset)
		}

		// Nearby strings
		if len(match.Context.NearbyStrings) > 0 {
			fmt.Printf("  %s│%s\n", ui.BrightRed, ui.Reset)
			fmt.Printf("  %s│%s %sNearby strings:%s\n",
				ui.BrightRed, ui.Reset,
				ui.Gray+ui.Underline, ui.Reset)
			for _, s := range match.Context.NearbyStrings {
				display := s
				if len(display) > 80 {
					display = display[:80] + "..."
				}
				fmt.Printf("  %s|%s   %s->%s \"%s%s%s\"\n",
					ui.BrightRed, ui.Reset,
					ui.Cyan, ui.Reset,
					ui.BrightYellow, display, ui.Reset)
			}
		}

		// Nearby imports
		if len(match.Context.Imports) > 0 {
			fmt.Printf("  %s│%s\n", ui.BrightRed, ui.Reset)
			fmt.Printf("  %s│%s %sNearby imports:%s\n",
				ui.BrightRed, ui.Reset,
				ui.Gray+ui.Underline, ui.Reset)
			for _, imp := range match.Context.Imports {
				fmt.Printf("  %s|%s   %s->%s %s%s%s\n",
					ui.BrightRed, ui.Reset,
					ui.Magenta, ui.Reset,
					ui.BrightCyan, imp, ui.Reset)
			}
		}

		// Hex dump (verbose only)
		if r.Verbose && match.Context.HexDump != "" {
			fmt.Printf("  %s│%s\n", ui.BrightRed, ui.Reset)
			fmt.Printf("  %s│%s %sHex dump:%s\n",
				ui.BrightRed, ui.Reset,
				ui.Gray+ui.Underline, ui.Reset)
			for _, line := range strings.Split(match.Context.HexDump, "\n") {
				if line != "" {
					// Color the offset portion (first 10 chars)
					if len(line) > 10 {
						fmt.Printf("  %s│%s   %s%s%s%s\n",
							ui.BrightRed, ui.Reset,
							ui.Gray, line[:10], ui.Reset, line[10:])
					} else {
						fmt.Printf("  %s│%s   %s\n",
							ui.BrightRed, ui.Reset, line)
					}
				}
			}
		}

		fmt.Printf("  %s└%s%s\n\n",
			ui.BrightRed,
			strings.Repeat("─", 56),
			ui.Reset)
	}

	// PE section summary (verbose)
	if result.PEInfo != nil && r.Verbose {
		fmt.Println(ui.SectionHeader("PE SECTION MAP"))
		fmt.Println(indent(result.PEInfo.SectionSummary(), "    "))
	}

	return nil
}

// =============================================================================
// JSON reporter — structured output for tooling/CI integration
// =============================================================================

type JSONReporter struct {
	Pretty bool
	Output string // file path, empty for stdout
}

type jsonResult struct {
	FilePath   string       `json:"file_path"`
	FileSize   int64        `json:"file_size"`
	Detected   bool         `json:"detected"`
	ScanCount  int          `json:"scan_count"`
	Matches    []jsonMatch  `json:"matches"`
	PE         *jsonPE      `json:"pe,omitempty"`
}

type jsonMatch struct {
	Offset     int64    `json:"offset"`
	OffsetHex  string   `json:"offset_hex"`
	Length     int64    `json:"length"`
	Section    string   `json:"section,omitempty"`
	ThreatName string   `json:"threat_name,omitempty"`
	Strings    []string `json:"nearby_strings,omitempty"`
	Imports    []string `json:"nearby_imports,omitempty"`
	RVA        string   `json:"rva,omitempty"`
	Desc       string   `json:"description,omitempty"`
}

type jsonPE struct {
	Is64Bit    bool   `json:"is_64bit"`
	EntryPoint string `json:"entry_point"`
	Sections   int    `json:"sections"`
}

func (r *JSONReporter) Report(result *splitter.Result) error {
	jr := jsonResult{
		FilePath:  result.FilePath,
		FileSize:  result.FileSize,
		Detected:  result.Detected,
		ScanCount: result.ScanCount,
	}

	for _, m := range result.Matches {
		jm := jsonMatch{
			Offset:     m.Offset,
			OffsetHex:  fmt.Sprintf("0x%08X", m.Offset),
			Length:     m.Length,
			Section:    m.Section,
			ThreatName: m.ThreatName,
			Strings:    m.Context.NearbyStrings,
			Imports:    m.Context.Imports,
			RVA:        fmt.Sprintf("0x%08X", m.Context.RVA),
			Desc:       m.Context.Description,
		}
		jr.Matches = append(jr.Matches, jm)
	}

	if result.PEInfo != nil {
		jr.PE = &jsonPE{
			Is64Bit:    result.PEInfo.Is64Bit,
			EntryPoint: fmt.Sprintf("0x%08X", result.PEInfo.EntryPoint),
			Sections:   len(result.PEInfo.Sections),
		}
	}

	var data []byte
	var err error
	if r.Pretty {
		data, err = json.MarshalIndent(jr, "", "  ")
	} else {
		data, err = json.Marshal(jr)
	}
	if err != nil {
		return err
	}

	if r.Output != "" {
		return os.WriteFile(r.Output, data, 0644)
	}

	fmt.Println(string(data))
	return nil
}

func indent(s string, prefix string) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		if line != "" {
			lines[i] = prefix + line
		}
	}
	return strings.Join(lines, "\n")
}
