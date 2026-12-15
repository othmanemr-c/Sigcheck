package cmd

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/othmane/sigcheck/pkg/analyzer"
	"github.com/othmane/sigcheck/pkg/cloud"
	"github.com/othmane/sigcheck/pkg/defender"
	"github.com/othmane/sigcheck/pkg/dotnet"
	"github.com/othmane/sigcheck/pkg/edr"
	"github.com/othmane/sigcheck/pkg/etw"
	"github.com/othmane/sigcheck/pkg/mde"
	"github.com/othmane/sigcheck/pkg/scriptscan"
	"github.com/othmane/sigcheck/pkg/multiformat"
	"github.com/othmane/sigcheck/pkg/patcher"
	"github.com/othmane/sigcheck/pkg/reporter"
	"github.com/othmane/sigcheck/pkg/scanner"
	"github.com/othmane/sigcheck/pkg/splitter"
	"github.com/othmane/sigcheck/pkg/ui"
	"github.com/othmane/sigcheck/pkg/vdm"
	"github.com/othmane/sigcheck/pkg/yaragen"
)

var (
	outputFormat string
	scanMode     string
	findAll      bool
	workers      int
	verbose      bool
	autoPatch    bool
	patchOutput  string
	cloudDiff    bool
	genYara      bool
	yaraOutput   string
	captureETW   bool
	noColor      bool
	vdmPath      string
	vdmQuery     string
	vdmTop       int
	vdmMinConf   float64
	showVTLink   bool
	safeMode     bool
)

var rootCmd = &cobra.Command{
	Use:   "sigcheck",
	Short: "Binary analysis framework",
	Long: `SigCheck -- Multi-engine binary analysis and signature isolation framework.

Features:
  scan      Isolate exact bytes flagged by Defender (static + AMSI)
  patch     Auto-patch detected signatures and validate evasion
  cloud     Compare local vs cloud-delivered detections (enriched)
  yara      Generate YARA rules from isolated signatures
  vdm       Cross-reference binary against ExtractedDefender signatures
  info      Audit Defender configuration and engine versions
  edr       Audit endpoint security (EDR, MDE, hooks, ASR, AMSI)
  etw       Capture Defender ETW events during scan
  dotnet    Analyze .NET assembly for suspicious patterns
  detect    Identify payload format (PE, shellcode, PS1, VBA, HTA)
  script    Scan scripts (.ps1, .vbs, .hta, .bat) and show flagged lines`,
}

// ─── scan ────────────────────────────────────────────────────────────────────

var scanCmd = &cobra.Command{
	Use:   "scan [file]",
	Short: "Isolate signature bytes in a target file",
	Args:  cobra.ExactArgs(1),
	RunE:  runScan,
}

func runScan(cmd *cobra.Command, args []string) error {
	filePath := args[0]

	// Print banner
	fmt.Print(ui.Banner())

	// Validate file exists
	info, err := os.Stat(filePath)
	if os.IsNotExist(err) {
		return fmt.Errorf("file not found: %s", filePath)
	}

	fmt.Println(ui.SectionHeader("TARGET"))
	fmt.Println(ui.StatusLine("File", filePath))
	fmt.Println(ui.StatusLine("Size", fmt.Sprintf("%d bytes (%.2f KB)", info.Size(), float64(info.Size())/1024)))

	// Setup temp dir with Defender exclusion
	tempDir, cleanup, err := splitter.SetupTempDir()
	if err != nil {
		return fmt.Errorf("failed to setup temp dir: %w", err)
	}
	defer cleanup()

	// Auto-detect file format
	detected, _ := multiformat.Detect(filePath)
	if detected != nil && detected.Format != multiformat.FormatUnknown {
		fmt.Println(ui.StatusLine("Format", fmt.Sprintf("%s (%s)", detected.Format, detected.Details)))

		// .NET assembly: run dotnet analyzer alongside normal scan
		if detected.Format == multiformat.FormatDotNet {
			data, _ := os.ReadFile(filePath)
			if dnResult, err := dotnet.Analyze(data); err == nil {
				fmt.Print(dotnet.Summary(dnResult))
			}
		}

		// Non-PE formats: wrap for scanning
		if detected.Format != multiformat.FormatPE && detected.Format != multiformat.FormatDotNet {
			wrap, err := multiformat.WrapForScan(context.Background(), filePath, detected.Format, tempDir)
			if err != nil {
				fmt.Fprintln(os.Stderr, ui.Warning(fmt.Sprintf("Format wrapping failed: %v, scanning raw file", err)))
			} else if wrap.TempFile != filePath {
				fmt.Println(ui.Info(fmt.Sprintf("Wrapped as %s for scanning", wrap.WrapperType)))
				defer wrap.Cleanup()
				filePath = wrap.TempFile
			}
		}
	}

	// Initialize scanner(s) based on mode
	scanners := buildScanners(scanMode)
	if len(scanners) == 0 {
		return fmt.Errorf("no scanners available (is Defender installed?)")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	// Configure splitter with live progress
	progress := ui.NewProgress(0, "Scanning") // indeterminate until we know section count
	cfg := splitter.Config{
		FindAll: findAll,
		MinSize: 64,
		Workers: workers,
		PEAware: true,
		Verbose: verbose,
		TempDir: tempDir,
		OnScan: func(ev splitter.ScanEvent) {
			phase := ev.Phase
			if ev.Section != "" {
				phase = ev.Section
			}
			progress.SetMessage(fmt.Sprintf("Scan #%d -- %s", ev.ScanNumber, phase))
			progress.Increment()
		},
	}

	// Run split analysis against each scanner
	for _, sc := range scanners {
		if !sc.IsAvailable() {
			fmt.Fprintln(os.Stderr, ui.Warning(fmt.Sprintf("Scanner %s not available, skipping", sc.Name())))
			continue
		}

		fmt.Println(ui.SectionHeader("SCAN -- " + sc.Name()))

		// ETW capture wrapping
		var etwResult *etw.CaptureResult
		scanFn := func() (*splitter.Result, error) {
			return splitter.Split(ctx, filePath, sc, cfg)
		}

		var result *splitter.Result
		if captureETW {
			fmt.Println(ui.Info("ETW event capture enabled"))
			var scanErr error
			etwResult, _ = etw.Capture(ctx, func() error {
				result, scanErr = scanFn()
				return scanErr
			})
			if scanErr != nil {
				fmt.Fprintln(os.Stderr, ui.Error(fmt.Sprintf("%s scan failed: %v", sc.Name(), scanErr)))
				continue
			}
		} else {
			var scanErr error
			result, scanErr = scanFn()
			if scanErr != nil {
				fmt.Fprintln(os.Stderr, ui.Error(fmt.Sprintf("%s scan failed: %v", sc.Name(), scanErr)))
				continue
			}
		}

		// Stop progress indicator
		progress.Finish()

		// Deep analysis
		analyses := analyzer.Analyze(result)

		// Report
		rep := buildReporter()
		if err := rep.Report(result); err != nil {
			fmt.Fprintln(os.Stderr, ui.Error(fmt.Sprintf("Report failed: %v", err)))
		}

		// Print analysis details
		if len(analyses) > 0 {
			fmt.Println(ui.SectionHeader("ANALYSIS"))
			for _, a := range analyses {
				fmt.Printf("  %s>%s Type: %s%s%s | Confidence: %s%.0f%%%s\n",
					ui.Cyan, ui.Reset,
					ui.Yellow, a.SigType, ui.Reset,
					ui.BrightGreen, a.Confidence*100, ui.Reset)
				fmt.Printf("    %sSuggestion:%s %s\n", ui.Gray, ui.Reset, a.Suggestion)
				if len(a.RelatedAPIs) > 0 {
					fmt.Printf("    %sSuspicious APIs:%s %v\n", ui.Gray, ui.Reset, a.RelatedAPIs)
				}
			}
		}

		// ETW summary
		if etwResult != nil && etwResult.TotalEvents > 0 {
			fmt.Print(etw.Summary(etwResult))
		}

		// Auto-patch if requested
		if autoPatch && result.Detected {
			fmt.Println(ui.SectionHeader("AUTO-PATCH"))
			if safeMode {
				fmt.Println(ui.Info("Safe mode enabled — CODE_PATTERN signatures will NOT be auto-patched"))
			}
			pcfg := patcher.PatchConfig{SafeMode: safeMode}
			patchResult, err := patcher.AutoPatch(ctx, filePath, result, sc, cfg, pcfg)
			if err != nil {
				fmt.Fprintln(os.Stderr, ui.Error(fmt.Sprintf("Auto-patch failed: %v", err)))
			} else {
				// Display advisories first (safe mode skipped regions)
				if len(patchResult.Advisories) > 0 {
					fmt.Println()
					fmt.Println(ui.SectionHeader("CODE ADVISORIES (not patched)"))
					for i, adv := range patchResult.Advisories {
						fmt.Printf("  [ADVISORY %d] Code region at 0x%X (%d bytes)\n", i+1, adv.Offset, adv.Length)
						if len(adv.DangerBytes) > 0 {
							fmt.Println("  Critical instructions found (DO NOT blindly modify):")
							for _, d := range adv.DangerBytes {
								fmt.Printf("    ⚠ %s\n", d)
							}
						}
						if len(adv.Disassembly) > 0 {
							fmt.Println("  Disassembly:")
							for _, d := range adv.Disassembly {
								fmt.Println(d)
							}
						}
						fmt.Println("  Hex: " + adv.HexDump)
						fmt.Println("  Suggestions:")
						for _, s := range adv.Suggestions {
							fmt.Printf("    → %s\n", s)
						}
						fmt.Println()
					}
				}

				outPath := patchOutput
				if outPath == "" {
					outPath = filePath + ".patched"
				}
				if len(patchResult.Patches) > 0 {
					if err := os.WriteFile(outPath, patchResult.PatchedData, 0755); err != nil {
						return fmt.Errorf("failed to write patched file: %w", err)
					}
					fmt.Println(ui.Success(fmt.Sprintf("Patched file written to: %s", outPath)))
				}
				fmt.Println(ui.StatusLine("Patches applied", fmt.Sprintf("%d", len(patchResult.Patches))))
				if len(patchResult.Advisories) > 0 {
					fmt.Println(ui.StatusLine("Code regions skipped (safe)", fmt.Sprintf("%d", len(patchResult.Advisories))))
				}
				if patchResult.StillDetected {
					fmt.Println(ui.Detected("Post-patch: STILL DETECTED"))
					if len(patchResult.Advisories) > 0 {
						fmt.Println(ui.Info("Remaining detections may be from skipped CODE_PATTERN regions — review advisories above"))
					}
				} else {
					fmt.Println(ui.Clean("Post-patch: CLEAN"))
				}
			}
		}

		// YARA generation if requested
		if genYara && result.Detected {
			fmt.Println(ui.SectionHeader("YARA RULE"))
			rule, err := yaragen.Generate(result, filePath)
			if err != nil {
				fmt.Fprintln(os.Stderr, ui.Error(fmt.Sprintf("YARA generation failed: %v", err)))
			} else if yaraOutput != "" {
				os.WriteFile(yaraOutput, []byte(rule.RuleText), 0644)
				fmt.Println(ui.Success(fmt.Sprintf("YARA rule written to: %s", yaraOutput)))
			} else {
				fmt.Println(rule.RuleText)
			}
		}
	}

	// Cloud diff if requested
	if cloudDiff {
		fmt.Println(ui.SectionHeader("CLOUD VERDICT DIFF"))
		diff, err := cloud.DiffVerdicts(ctx, filePath, cfg.TempDir)
		if err != nil {
			fmt.Fprintln(os.Stderr, ui.Error(fmt.Sprintf("Cloud diff failed: %v", err)))
		} else {
			printCloudDiff(diff)
		}
	}

	return nil
}

// ─── patch ───────────────────────────────────────────────────────────────────

var patchCmd = &cobra.Command{
	Use:   "patch [file]",
	Short: "Auto-patch signatures and validate evasion",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		autoPatch = true
		findAll = true // Must find ALL signatures to patch them all
		return runScan(cmd, args)
	},
}

// ─── cloud ───────────────────────────────────────────────────────────────────

var cloudCmd = &cobra.Command{
	Use:   "cloud [file]",
	Short: "Compare local vs cloud-delivered detections",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := context.Background()
		tmpDir, _ := os.MkdirTemp("", "sigcheck-cloud-*")
		defer os.RemoveAll(tmpDir)
		diff, err := cloud.DiffVerdicts(ctx, args[0], tmpDir)
		if err != nil {
			return err
		}
		printCloudDiff(diff)
		return nil
	},
}

// ─── yara ────────────────────────────────────────────────────────────────────

var yaraCmd = &cobra.Command{
	Use:   "yara [file]",
	Short: "Generate YARA rule from detected signatures",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		genYara = true
		return runScan(cmd, args)
	},
}

// ─── info ────────────────────────────────────────────────────────────────────

var infoCmd = &cobra.Command{
	Use:   "info",
	Short: "Audit Defender configuration and engine status",
	RunE:  runInfo,
}

func runInfo(cmd *cobra.Command, args []string) error {
	config, err := defender.Audit()
	if err != nil {
		return fmt.Errorf("audit failed: %w", err)
	}
	fmt.Print(defender.AuditSummary(config))
	return nil
}

// ─── amsi ────────────────────────────────────────────────────────────────────

var amsiCmd = &cobra.Command{
	Use:   "amsi [file]",
	Short: "Test payload against AMSI (in-memory scan)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		scanMode = "amsi"
		return runScan(cmd, args)
	},
}

// ─── dotnet ─────────────────────────────────────────────────────────────────

var dotnetCmd = &cobra.Command{
	Use:   "dotnet [file]",
	Short: "Analyze a .NET assembly for suspicious patterns",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		data, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		result, err := dotnet.Analyze(data)
		if err != nil {
			return fmt.Errorf(".NET analysis failed: %w", err)
		}
		fmt.Print(dotnet.Summary(result))
		return nil
	},
}

// ─── etw ────────────────────────────────────────────────────────────────────

var etwCmd = &cobra.Command{
	Use:   "etw [file]",
	Short: "Scan a file while capturing Defender ETW events",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		captureETW = true
		return runScan(cmd, args)
	},
}

// ─── edr ────────────────────────────────────────────────────────────────────

var edrCmd = &cobra.Command{
	Use:   "edr",
	Short: "Audit endpoint security: EDR products, MDE, ntdll hooks, ASR rules, AMSI providers",
	RunE: func(cmd *cobra.Command, args []string) error {
		fmt.Print(ui.Banner())
		fmt.Println(ui.SectionHeader("EDR / ENDPOINT AUDIT"))
		fmt.Println(ui.Info("Enumerating security products, hooks, and policies..."))

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()

		result, err := edr.Audit(ctx)
		if err != nil {
			return fmt.Errorf("EDR audit failed: %w", err)
		}

		fmt.Print(edr.FormatReport(result))
		return nil
	},
}

// ─── vdm ────────────────────────────────────────────────────────────────────

var vdmCmd = &cobra.Command{
	Use:   "vdm [file]",
	Short: "Cross-reference binary against ExtractedDefender signature database",
	Long: `Cross-reference a binary against a local clone of ExtractedDefender
(https://github.com/HackingLZ/ExtractedDefender).

Searches the decompiled VDM signature database for patterns that match
the target binary. Supports searching by binary content, threat name,
or MITRE ATT&CK technique.

Requires --db pointing to your local ExtractedDefender clone.`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		fmt.Print(ui.Banner())

		if vdmPath == "" {
			return fmt.Errorf("--db flag required: path to ExtractedDefender clone\n  git clone https://github.com/HackingLZ/ExtractedDefender")
		}

		fmt.Println(ui.SectionHeader("VDM SIGNATURE DATABASE"))
		fmt.Println(ui.Info(fmt.Sprintf("Loading database from: %s", vdmPath)))

		db, err := vdm.LoadDatabase(vdmPath)
		if err != nil {
			return fmt.Errorf("failed to load VDM database: %w", err)
		}

		fmt.Print(vdm.Summary(db))

		// If a query is provided (search by name/MITRE), do that
		if vdmQuery != "" {
			fmt.Println(ui.SectionHeader("QUERY RESULTS"))

			// Try MITRE first
			if strings.HasPrefix(strings.ToUpper(vdmQuery), "T") {
				matches := db.SearchByMITRE(vdmQuery)
				if len(matches) > 0 {
					fmt.Println(ui.Info(fmt.Sprintf("Found %d rules for MITRE technique %s:", len(matches), vdmQuery)))
					for i, m := range matches {
						if i >= 20 {
							fmt.Printf("  ... and %d more\n", len(matches)-20)
							break
						}
						fmt.Printf("  [%d] %s (%s/%s)\n", i+1, m.ThreatName, m.Category, m.FileName)
					}
					return nil
				}
			}

			// Search by threat name
			matches := db.SearchByThreatName(vdmQuery)
			if len(matches) > 0 {
				fmt.Println(ui.Info(fmt.Sprintf("Found %d rules matching '%s':", len(matches), vdmQuery)))
				for i, m := range matches {
					if i >= 20 {
						fmt.Printf("  ... and %d more\n", len(matches)-20)
						break
					}
					fmt.Printf("  [%d] %s (%s/%s)\n", i+1, m.ThreatName, m.Category, m.FileName)
					if len(m.Strings) > 0 {
						fmt.Printf("       Strings: %v\n", truncateSlice(m.Strings, 5))
					}
					if m.MITRETech != "" {
						fmt.Printf("       MITRE: %s\n", m.MITRETech)
					}
				}
			} else {
				fmt.Println(ui.Warning(fmt.Sprintf("No rules found matching '%s'", vdmQuery)))
			}
			return nil
		}

		// If a file is provided, cross-reference it
		if len(args) == 0 {
			fmt.Println(ui.Info("No file specified -- showing database summary only"))
			fmt.Println(ui.Info("Usage: sigcheck vdm <file> --db /path/to/ExtractedDefender"))
			fmt.Println(ui.Info("       sigcheck vdm --db /path/to/ExtractedDefender --query mimikatz"))
			fmt.Println(ui.Info("       sigcheck vdm --db /path/to/ExtractedDefender --query T1003"))
			return nil
		}

		filePath := args[0]
		data, err := os.ReadFile(filePath)
		if err != nil {
			return fmt.Errorf("failed to read file: %w", err)
		}

		fmt.Println(ui.SectionHeader("BINARY CROSS-REFERENCE"))
		fmt.Println(ui.Info(fmt.Sprintf("Searching %s (%d bytes) against %d rules...", filePath, len(data), db.TotalRules)))

		allMatches := db.SearchBinary(data)

		// Apply confidence filter
		var matches []vdm.MatchResult
		for _, m := range allMatches {
			if m.Confidence >= vdmMinConf {
				matches = append(matches, m)
			}
		}

		if len(matches) == 0 {
			fmt.Println(ui.Info("No matches found in ExtractedDefender database."))
			return nil
		}

		// Group matches by threat name
		type threatGroup struct {
			Name       string
			Matches    []vdm.MatchResult
			MaxConf    float64
			Categories map[string]bool
		}
		grouped := make(map[string]*threatGroup)
		var groupOrder []string

		for _, m := range matches {
			name := m.Entry.ThreatName
			if name == "" {
				name = "(unnamed rule)"
			}
			g, exists := grouped[name]
			if !exists {
				g = &threatGroup{Name: name, Categories: make(map[string]bool)}
				grouped[name] = g
				groupOrder = append(groupOrder, name)
			}
			g.Matches = append(g.Matches, m)
			g.Categories[m.Entry.Category] = true
			if m.Confidence > g.MaxConf {
				g.MaxConf = m.Confidence
			}
		}

		// Sort groups by max confidence descending, then match count
		sort.SliceStable(groupOrder, func(i, j int) bool {
			gi, gj := grouped[groupOrder[i]], grouped[groupOrder[j]]
			if gi.MaxConf != gj.MaxConf {
				return gi.MaxConf > gj.MaxConf
			}
			return len(gi.Matches) > len(gj.Matches)
		})

		// Apply --top limit
		displayCount := len(groupOrder)
		if vdmTop > 0 && vdmTop < displayCount {
			displayCount = vdmTop
		}

		fmt.Println(ui.SectionHeader("THREAT FAMILIES"))
		fmt.Println(ui.StatusLine("Total matches", fmt.Sprintf("%d", len(matches))))
		fmt.Println(ui.StatusLine("Unique threats", fmt.Sprintf("%d", len(grouped))))
		if vdmMinConf > 0 {
			fmt.Println(ui.StatusLine("Min confidence", fmt.Sprintf("%.0f%%", vdmMinConf*100)))
		}
		if vdmTop > 0 {
			fmt.Println(ui.StatusLine("Showing top", fmt.Sprintf("%d", displayCount)))
		}
		fmt.Println()

		for i := 0; i < displayCount; i++ {
			g := grouped[groupOrder[i]]
			fmt.Printf("  [%d] %s\n", i+1, g.Name)
			fmt.Printf("      Matches:     %d\n", len(g.Matches))
			fmt.Printf("      Confidence:  %.0f%%\n", g.MaxConf*100)

			// Show top 3 matched strings for context
			shown := 0
			for _, m := range g.Matches {
				if shown >= 3 {
					break
				}
				fmt.Printf("      -> %s at 0x%08X (%s)\n", truncate(m.MatchedOn, 50), m.Offset, m.MatchType)
				shown++
			}
			if len(g.Matches) > 3 {
				fmt.Printf("      ... +%d more matches\n", len(g.Matches)-3)
			}
			fmt.Println()
		}

		if vdmTop > 0 && len(groupOrder) > displayCount {
			fmt.Printf("  ... %d more threat families (use --top %d to see all)\n\n", len(groupOrder)-displayCount, len(groupOrder))
		}

		return nil
	},
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}

func truncateSlice(s []string, max int) []string {
	if len(s) <= max {
		return s
	}
	return append(s[:max], fmt.Sprintf("... +%d more", len(s)-max))
}

// ─── mde ────────────────────────────────────────────────────────────────────

var mdeCmd = &cobra.Command{
	Use:   "mde [file]",
	Short: "Analyze how MDE would evaluate a file (behavioral, heuristic, cloud indicators)",
	Long: `Performs Microsoft Defender for Endpoint-style analysis on a binary.
Checks for behavioral indicators (suspicious API imports, injection patterns),
credential access patterns, evasion techniques, persistence mechanisms,
network indicators, PE anomalies, and AMSI bypass patterns.
Maps findings to MITRE ATT&CK techniques and assigns a risk score.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		data, err := os.ReadFile(args[0])
		if err != nil {
			return fmt.Errorf("failed to read file: %w", err)
		}

		fmt.Print(ui.Banner())
		fmt.Println(ui.SectionHeader("MDE BEHAVIORAL ANALYSIS"))
		fmt.Println(ui.StatusLine("File", args[0]))
		fmt.Println(ui.StatusLine("Size", fmt.Sprintf("%d bytes", len(data))))
		fmt.Println()

		result := mde.AnalyzeFile(data, args[0])
		fmt.Print(mde.FormatResult(result))
		return nil
	},
}

// ─── script ─────────────────────────────────────────────────────────────────

var scriptCmd = &cobra.Command{
	Use:   "script [file]",
	Short: "Scan a script file and show which lines are flagged by Defender",
	Long: `Performs line-level binary search on script files (.ps1, .psm1, .psd1,
.vbs, .vba, .bat, .cmd, .js, .hta) to identify exactly which lines
trigger Microsoft Defender detection. Shows flagged lines with surrounding
context for quick identification and remediation.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		filePath := args[0]

		fmt.Print(ui.Banner())

		// Validate file exists
		info, err := os.Stat(filePath)
		if os.IsNotExist(err) {
			return fmt.Errorf("file not found: %s", filePath)
		}

		// Check if it's a supported script type
		scriptType, supported := scriptscan.IsSupported(filePath)
		if !supported {
			return fmt.Errorf("unsupported script type: %s\nSupported: .ps1, .psm1, .psd1, .vbs, .vba, .bat, .cmd, .js, .hta", filePath)
		}

		fmt.Println(ui.SectionHeader("SCRIPT SCAN"))
		fmt.Println(ui.StatusLine("File", filePath))
		fmt.Println(ui.StatusLine("Size", fmt.Sprintf("%d bytes", info.Size())))
		fmt.Println(ui.StatusLine("Type", scriptType))

		// Setup temp dir
		tempDir, cleanup, err := splitter.SetupTempDir()
		if err != nil {
			return fmt.Errorf("failed to setup temp dir: %w", err)
		}
		defer cleanup()

		// Use Defender static scanner
		sc := scanner.NewDefenderScanner()
		if !sc.IsAvailable() {
			return fmt.Errorf("Defender scanner not available")
		}

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()

		fmt.Println(ui.Info("Scanning script line-by-line..."))
		fmt.Println()

		result, err := scriptscan.Scan(ctx, filePath, sc, tempDir)
		if err != nil {
			return fmt.Errorf("script scan failed: %w", err)
		}

		fmt.Println(ui.StatusLine("Lines", fmt.Sprintf("%d", result.TotalLines)))
		fmt.Println(ui.StatusLine("Scans performed", fmt.Sprintf("%d", result.ScanCount)))
		fmt.Println()

		if !result.Detected {
			fmt.Println(ui.Clean("No signatures detected"))
		} else {
			fmt.Println(ui.Detected(result.ThreatName))
			fmt.Println()
			fmt.Println(ui.SectionHeader("FLAGGED LINES"))
			fmt.Print(scriptscan.FormatResult(result))
		}

		return nil
	},
}

// ─── detect ─────────────────────────────────────────────────────────────────

var detectCmd = &cobra.Command{
	Use:   "detect [file]",
	Short: "Detect payload format (PE, shellcode, PS1, VBA, HTA, JScript)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		detected, err := multiformat.Detect(args[0])
		if err != nil {
			return err
		}
		printFormat(detected)
		return nil
	},
}

func printFormat(f *multiformat.DetectedFormat) {
	fmt.Print(ui.Banner())
	fmt.Println(ui.SectionHeader("FORMAT DETECTION"))
	fmt.Println(ui.StatusLine("Format", string(f.Format)))
	fmt.Println(ui.StatusLine("Confidence", fmt.Sprintf("%.0f%%", f.Confidence*100)))
	fmt.Println(ui.StatusLine("Details", f.Details))
}

// ─── init & helpers ──────────────────────────────────────────────────────────

func init() {
	// Global flags
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "Verbose output with hex dumps")
	rootCmd.PersistentFlags().StringVarP(&outputFormat, "output", "o", "console", "Output format: console, json")

	// Scan flags
	scanCmd.Flags().StringVarP(&scanMode, "mode", "m", "static", "Scan mode: static, amsi, both")
	scanCmd.Flags().BoolVarP(&findAll, "all", "a", false, "Find ALL signatures (don't stop at first)")
	scanCmd.Flags().IntVarP(&workers, "workers", "w", 4, "Parallel scan workers")
	scanCmd.Flags().BoolVar(&autoPatch, "patch", false, "Auto-patch detected signatures")
	scanCmd.Flags().StringVar(&patchOutput, "patch-out", "", "Output path for patched file")
	scanCmd.Flags().BoolVar(&cloudDiff, "cloud", false, "Also run cloud verdict diff")
	scanCmd.Flags().BoolVar(&genYara, "yara", false, "Generate YARA rule from findings")
	scanCmd.Flags().StringVar(&yaraOutput, "yara-out", "", "Output path for YARA rule")
	scanCmd.Flags().BoolVar(&captureETW, "etw", false, "Capture Defender ETW events during scan")

	// Patch command flags
	patchCmd.Flags().StringVar(&patchOutput, "out", "", "Output path for patched file")
	patchCmd.Flags().StringVarP(&scanMode, "mode", "m", "static", "Scan mode: static, amsi, both")
	patchCmd.Flags().BoolVar(&safeMode, "safe", false, "Safe mode: don't auto-patch CODE_PATTERN (show advisory instead)")

	// Safe flag on scan --patch too
	scanCmd.Flags().BoolVar(&safeMode, "safe", false, "Safe mode: don't auto-patch CODE_PATTERN (show advisory instead)")

	// YARA command flags
	yaraCmd.Flags().StringVar(&yaraOutput, "out", "", "Output path for YARA rule")

	// Cloud command flags
	cloudCmd.Flags().BoolVar(&showVTLink, "vt", false, "Show VirusTotal link (OPSEC: exposes hash to VT if clicked)")

	// VDM command flags
	vdmCmd.Flags().StringVar(&vdmPath, "db", "", "Path to local ExtractedDefender clone")
	vdmCmd.Flags().StringVar(&vdmQuery, "query", "", "Search by threat name or MITRE technique (e.g. mimikatz, T1003)")
	vdmCmd.Flags().IntVar(&vdmTop, "top", 20, "Show top N threat families (0 = all)")
	vdmCmd.Flags().Float64Var(&vdmMinConf, "min-confidence", 0, "Minimum confidence threshold (0.0-1.0)")

	rootCmd.AddCommand(scanCmd)
	rootCmd.AddCommand(patchCmd)
	rootCmd.AddCommand(cloudCmd)
	rootCmd.AddCommand(yaraCmd)
	rootCmd.AddCommand(amsiCmd)
	rootCmd.AddCommand(infoCmd)
	rootCmd.AddCommand(dotnetCmd)
	rootCmd.AddCommand(etwCmd)
	rootCmd.AddCommand(detectCmd)
	rootCmd.AddCommand(scriptCmd)
	rootCmd.AddCommand(edrCmd)
	rootCmd.AddCommand(vdmCmd)
	rootCmd.AddCommand(mdeCmd)
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func buildScanners(mode string) []scanner.Scanner {
	var scanners []scanner.Scanner
	switch mode {
	case "static":
		scanners = append(scanners, scanner.NewDefenderScanner())
	case "amsi":
		scanners = append(scanners, scanner.NewAMSIScanner())
	case "both":
		scanners = append(scanners, scanner.NewDefenderScanner())
		scanners = append(scanners, scanner.NewAMSIScanner())
	}
	return scanners
}

func buildReporter() reporter.Reporter {
	switch outputFormat {
	case "json":
		return &reporter.JSONReporter{Pretty: true}
	default:
		return &reporter.ConsoleReporter{Verbose: verbose}
	}
}

func printCloudDiff(diff *cloud.DiffResult) {
	fmt.Print(ui.Banner())

	// File info section
	fmt.Println(ui.SectionHeader("TARGET FILE"))
	if diff.FileHash != "" {
		fmt.Println(ui.StatusLine("SHA256", diff.FileHash))
		if showVTLink {
			fmt.Println(ui.StatusLine("VirusTotal", fmt.Sprintf("https://www.virustotal.com/gui/file/%s", diff.FileHash)))
		} else {
			fmt.Println(ui.Info("VT link hidden (OPSEC) -- use --vt flag to show"))
		}
	}
	if diff.FileSize > 0 {
		fmt.Println(ui.StatusLine("Size", fmt.Sprintf("%d bytes (%.2f KB)", diff.FileSize, float64(diff.FileSize)/1024)))
	}

	// Defender engine info
	if diff.DefenderInfo != nil {
		fmt.Println(ui.SectionHeader("DEFENDER ENGINE"))
		if diff.DefenderInfo.EngineVersion != "" {
			fmt.Println(ui.StatusLine("Engine version", diff.DefenderInfo.EngineVersion))
		}
		if diff.DefenderInfo.SignatureVersion != "" {
			fmt.Println(ui.StatusLine("Signature version", diff.DefenderInfo.SignatureVersion))
		}
		if diff.DefenderInfo.SignatureDate != "" {
			fmt.Println(ui.StatusLine("Last sig update", diff.DefenderInfo.SignatureDate))
		}
		if diff.DefenderInfo.CloudProtection != "" {
			fmt.Println(ui.StatusLine("Cloud protection", diff.DefenderInfo.CloudProtection))
		}
		if diff.DefenderInfo.CloudBlock != "" {
			fmt.Println(ui.StatusLine("Block at first sight", diff.DefenderInfo.CloudBlock))
		}
		if diff.DefenderInfo.SampleSubmission != "" {
			fmt.Println(ui.StatusLine("Sample submission", diff.DefenderInfo.SampleSubmission))
		}
	}

	// Verdict comparison
	fmt.Println(ui.SectionHeader("VERDICT COMPARISON"))
	fmt.Println(ui.StatusLine("Local verdict", verdictStr(diff.LocalVerdict)))
	fmt.Println(ui.StatusLine("Cloud verdict", verdictStr(diff.CloudVerdict)))
	fmt.Println(ui.StatusLine("Divergence", diff.Divergence))

	// Threat breakdown
	if diff.ThreatDetails != nil && diff.ThreatDetails.Family != "" {
		fmt.Println(ui.SectionHeader("THREAT BREAKDOWN"))
		fmt.Println(ui.StatusLine("Full name", diff.ThreatDetails.FullName))
		if diff.ThreatDetails.Category != "" {
			fmt.Println(ui.StatusLine("Category", diff.ThreatDetails.Category))
		}
		if diff.ThreatDetails.Platform != "" {
			fmt.Println(ui.StatusLine("Platform", diff.ThreatDetails.Platform))
		}
		fmt.Println(ui.StatusLine("Family", diff.ThreatDetails.Family))
		if diff.ThreatDetails.Variant != "" {
			fmt.Println(ui.StatusLine("Variant", diff.ThreatDetails.Variant))
		}

		// Explain variant suffix
		switch {
		case strings.HasSuffix(diff.ThreatDetails.Variant, "!rfn"):
			fmt.Println(ui.Info("!rfn = Real-time File Notification (cloud-delivered definition)"))
		case strings.HasSuffix(diff.ThreatDetails.Variant, "!ml"):
			fmt.Println(ui.Info("!ml = Machine Learning model detection (behavioral/heuristic)"))
		case strings.HasSuffix(diff.ThreatDetails.Variant, "!MTB"):
			fmt.Println(ui.Info("!MTB = Microsoft Threat Behavior (behavior-based detection)"))
		case strings.HasSuffix(diff.ThreatDetails.Variant, "!pz"):
			fmt.Println(ui.Info("!pz = Puzzle detection (cloud intelligence)"))
		case strings.Contains(diff.ThreatDetails.Variant, ".gen"):
			fmt.Println(ui.Info(".gen = Generic/heuristic detection (signature family match)"))
		}
	}

	// Divergence analysis
	fmt.Println(ui.SectionHeader("ANALYSIS"))
	switch diff.Divergence {
	case "CLOUD_ONLY":
		fmt.Println(ui.Warning("Cloud-delivered detection only -- NOT in local definitions"))
		fmt.Println(ui.Info("Implication: payload may evade offline/air-gapped environments"))
		fmt.Println(ui.Info("Strategy: target offline scanners, disable MAPS for testing"))
	case "LOCAL_ONLY":
		fmt.Println(ui.Warning("Local-only detection -- cloud did not flag this"))
		fmt.Println(ui.Info("Implication: static signature in VDM, should be patchable"))
		fmt.Println(ui.Info("Strategy: use 'sigcheck scan' to isolate, then 'sigcheck patch'"))
	case "BOTH_DETECT":
		fmt.Println(ui.Detected("Both local and cloud detect -- well-known threat"))
		fmt.Println(ui.Info("Implication: multiple signature layers, needs extensive patching"))
		fmt.Println(ui.Info("Strategy: heavy modification or custom loader required"))
	case "BOTH_DETECT_DIFFERENT":
		fmt.Println(ui.Warning("Both detect under DIFFERENT threat names -- interesting divergence"))
		fmt.Println(ui.Info("Local uses static VDM signatures, cloud uses ML/behavioral models"))
		fmt.Println(ui.Info("Strategy: patch static sigs first, then test cloud evasion separately"))
	case "BOTH_CLEAN":
		fmt.Println(ui.Clean("Clean in both local and cloud scans"))
		fmt.Println(ui.Info("Payload is currently undetected by Defender"))
	}
}

func verdictStr(v cloud.Verdict) string {
	if v.Detected {
		return fmt.Sprintf("DETECTED (%s)", v.ThreatName)
	}
	return "CLEAN"
}
