package cmd

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/othmane/sigcheck/pkg/scanner"
	"github.com/othmane/sigcheck/pkg/splitter"
	"github.com/othmane/sigcheck/pkg/ui"
)

var compareCmd = &cobra.Command{
	Use:   "compare [file1] [file2]",
	Short: "Compare signature profiles of two binaries (e.g., original vs patched)",
	Long: `Scan both binaries and show a visual diff of which signatures were
eliminated, added, or persist between them.

Useful for validating patches: compare the original and patched binary
to confirm all signatures were removed.`,
	Args: cobra.ExactArgs(2),
	RunE: runCompare,
}

func init() {
	compareCmd.Flags().StringVarP(&scanMode, "mode", "m", "static", "Scan mode: static, amsi, both")
	compareCmd.Flags().IntVarP(&workers, "workers", "w", 4, "Parallel scan workers")
	rootCmd.AddCommand(compareCmd)
}

func runCompare(cmd *cobra.Command, args []string) error {
	file1, file2 := args[0], args[1]

	fmt.Print(ui.Banner())

	// Validate both files exist
	for _, f := range []string{file1, file2} {
		if _, err := os.Stat(f); os.IsNotExist(err) {
			return fmt.Errorf("file not found: %s", f)
		}
	}

	tempDir, cleanup, err := splitter.SetupTempDir()
	if err != nil {
		return fmt.Errorf("failed to setup temp dir: %w", err)
	}
	defer cleanup()

	sc := buildScanners(scanMode)
	if len(sc) == 0 {
		return fmt.Errorf("no scanners available")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	cfg := splitter.Config{
		FindAll: true, // Always find all sigs for comparison
		MinSize: 64,
		Workers: workers,
		PEAware: true,
		Verbose: verbose,
		TempDir: tempDir,
	}

	// Scan file A
	fmt.Println(ui.SectionHeader("SCANNING FILE A"))
	fmt.Println(ui.StatusLine("File", file1))
	resultA, errA := scanFile(ctx, file1, sc[0], cfg)
	if errA != nil {
		return fmt.Errorf("scan of file A failed: %w", errA)
	}

	// Scan file B
	fmt.Println(ui.SectionHeader("SCANNING FILE B"))
	fmt.Println(ui.StatusLine("File", file2))
	resultB, errB := scanFile(ctx, file2, sc[0], cfg)
	if errB != nil {
		return fmt.Errorf("scan of file B failed: %w", errB)
	}

	// Print comparison
	printComparison(file1, file2, resultA, resultB)

	return nil
}

func scanFile(ctx context.Context, path string, sc scanner.Scanner, cfg splitter.Config) (*splitter.Result, error) {
	progress := ui.NewProgress(0, "Scanning")
	cfg.OnScan = func(ev splitter.ScanEvent) {
		phase := ev.Phase
		if ev.Section != "" {
			phase = ev.Section
		}
		progress.SetMessage(fmt.Sprintf("Scan #%d -- %s", ev.ScanNumber, phase))
		progress.Increment()
	}

	result, err := splitter.Split(ctx, path, sc, cfg)
	progress.Finish()
	return result, err
}

func printComparison(fileA, fileB string, a, b *splitter.Result) {
	fmt.Println(ui.SectionHeader("COMPARISON"))

	// Summary table
	fmt.Printf("  %s%-40s  %-40s%s\n",
		ui.Gray,
		truncPath(fileA, 40),
		truncPath(fileB, 40),
		ui.Reset)
	fmt.Printf("  %s%-40s  %-40s%s\n",
		ui.Gray,
		strings.Repeat("─", 40),
		strings.Repeat("─", 40),
		ui.Reset)

	// Detection status
	statusA := fmt.Sprintf("%s[+] CLEAN%s", ui.BrightGreen, ui.Reset)
	if a.Detected {
		statusA = fmt.Sprintf("%s[!] DETECTED (%d sigs)%s", ui.BrightRed, len(a.Matches), ui.Reset)
	}
	statusB := fmt.Sprintf("%s[+] CLEAN%s", ui.BrightGreen, ui.Reset)
	if b.Detected {
		statusB = fmt.Sprintf("%s[!] DETECTED (%d sigs)%s", ui.BrightRed, len(b.Matches), ui.Reset)
	}

	fmt.Printf("  %-50s  %-50s\n", statusA, statusB)
	fmt.Printf("  %sScans: %-34d  Scans: %-34d%s\n",
		ui.Gray, a.ScanCount, b.ScanCount, ui.Reset)
	fmt.Println()

	// Match analysis — build lookup maps by offset
	matchMapA := buildMatchMap(a.Matches)
	matchMapB := buildMatchMap(b.Matches)

	// Collect all unique offsets
	allOffsets := map[int64]bool{}
	for off := range matchMapA {
		allOffsets[off] = true
	}
	for off := range matchMapB {
		allOffsets[off] = true
	}

	if len(allOffsets) == 0 {
		fmt.Println(ui.Clean("Both files are clean -- no signatures to compare"))
		return
	}

	// Categorize: eliminated, added, persists
	var eliminated, added, persists []int64
	for off := range allOffsets {
		inA := matchMapA[off] != nil
		inB := matchMapB[off] != nil
		switch {
		case inA && !inB:
			eliminated = append(eliminated, off)
		case !inA && inB:
			added = append(added, off)
		case inA && inB:
			persists = append(persists, off)
		}
	}

	// Print eliminated signatures (good — patched out)
	if len(eliminated) > 0 {
		fmt.Printf("  %s[+] ELIMINATED%s -- %d signature(s) removed in file B:\n\n",
			ui.BrightGreen+ui.Bold, ui.Reset, len(eliminated))
		for _, off := range eliminated {
			m := matchMapA[off]
			fmt.Printf("    %s- 0x%08X%s  %s%d bytes%s  %s%s%s\n",
				ui.Green, off, ui.Reset,
				ui.Gray, m.Length, ui.Reset,
				ui.Dim, m.Section, ui.Reset)
		}
		fmt.Println()
	}

	// Print added signatures (bad — new detections)
	if len(added) > 0 {
		fmt.Printf("  %s[!] ADDED%s -- %d new signature(s) in file B:\n\n",
			ui.BrightRed+ui.Bold, ui.Reset, len(added))
		for _, off := range added {
			m := matchMapB[off]
			fmt.Printf("    %s+ 0x%08X%s  %s%d bytes%s  %s%s%s\n",
				ui.Red, off, ui.Reset,
				ui.Gray, m.Length, ui.Reset,
				ui.Dim, m.Section, ui.Reset)
		}
		fmt.Println()
	}

	// Print persistent signatures (unchanged)
	if len(persists) > 0 {
		fmt.Printf("  %s= PERSISTS%s -- %d signature(s) still present:\n\n",
			ui.BrightYellow+ui.Bold, ui.Reset, len(persists))
		for _, off := range persists {
			mA := matchMapA[off]
			mB := matchMapB[off]
			sizeInfo := fmt.Sprintf("%d bytes", mA.Length)
			if mA.Length != mB.Length {
				sizeInfo = fmt.Sprintf("%d->%d bytes", mA.Length, mB.Length)
			}
			fmt.Printf("    %s= 0x%08X%s  %s%s%s  %s%s%s\n",
				ui.Yellow, off, ui.Reset,
				ui.Gray, sizeInfo, ui.Reset,
				ui.Dim, mA.Section, ui.Reset)
		}
		fmt.Println()
	}

	// Final verdict
	if !b.Detected {
		fmt.Println(ui.Success("All signatures eliminated -- file B is CLEAN"))
	} else if len(eliminated) > 0 && len(persists) > 0 {
		fmt.Println(ui.Warning(fmt.Sprintf("Partial success: %d eliminated, %d still detected",
			len(eliminated), len(persists))))
	} else if len(added) > 0 {
		fmt.Println(ui.Error(fmt.Sprintf("Patch introduced %d new signature(s)", len(added))))
	}
}

func buildMatchMap(matches []splitter.Match) map[int64]*splitter.Match {
	m := map[int64]*splitter.Match{}
	for i := range matches {
		m[matches[i].Offset] = &matches[i]
	}
	return m
}

func truncPath(path string, maxLen int) string {
	if len(path) <= maxLen {
		return path
	}
	return "..." + path[len(path)-maxLen+3:]
}
