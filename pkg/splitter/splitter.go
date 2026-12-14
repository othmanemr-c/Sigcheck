package splitter

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/othmane/sigcheck/internal/pe"
	"github.com/othmane/sigcheck/pkg/scanner"
)

// Match represents a detected signature location in the binary
type Match struct {
	Offset     int64  // Start offset in original file
	Length     int64  // Length of flagged region
	Section    string // PE section name (.text, .rdata, etc.)
	ThreatName string
	Context    MatchContext
}

// MatchContext provides human-readable context about what was flagged
type MatchContext struct {
	HexDump      string   // Hex dump of flagged bytes
	NearbyStrings []string // Readable strings near the flagged area
	Imports      []string // Nearby import references
	RVA          uint32   // Relative Virtual Address
	Description  string   // Human-readable description of what this region contains
}

// ScanEvent carries progress info for each scan performed
type ScanEvent struct {
	ScanNumber int    // Current scan count
	Section    string // Section being scanned (if PE-aware)
	Phase      string // "section_test", "binary_search"
	RangeLo    int64  // Current search range start
	RangeHi    int64  // Current search range end
}

// Config controls the splitting behavior
type Config struct {
	FindAll     bool // Find all signatures, not just the first
	MinSize     int  // Minimum split size (stop refining below this)
	Workers     int  // Parallel scan workers
	PEAware     bool // Use PE section-aware splitting
	Verbose     bool
	TempDir     string
	OnScan      func(ScanEvent) // Called after each scan for progress tracking
}

func DefaultConfig() Config {
	return Config{
		FindAll:  false,
		MinSize:  64, // Narrow down to 64-byte precision
		Workers:  4,
		PEAware:  true,
		Verbose:  false,
	}
}

// Result holds the complete analysis results
type Result struct {
	FilePath    string
	FileSize    int64
	Detected    bool
	Matches     []Match
	ScanCount   int
	PEInfo      *pe.Info
}

// Split performs the binary search to isolate signature bytes
func Split(ctx context.Context, filePath string, sc scanner.Scanner, cfg Config) (*Result, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read file: %w", err)
	}

	result := &Result{
		FilePath: filePath,
		FileSize: int64(len(data)),
	}

	// Step 1: Initial scan — is the file even detected?
	verdict, err := scanBytes(ctx, sc, data, cfg.TempDir)
	if err != nil {
		return nil, fmt.Errorf("initial scan failed: %w", err)
	}
	result.ScanCount++

	if !verdict.Detected {
		result.Detected = false
		return result, nil
	}
	result.Detected = true

	// Step 2: Parse PE structure if applicable
	peInfo, peErr := pe.Parse(data)
	if peErr == nil {
		result.PEInfo = peInfo
	}

	// Step 3: PE-aware splitting or raw binary search
	if cfg.PEAware && peInfo != nil {
		matches, scans, err := peAwareSplit(ctx, sc, data, peInfo, cfg)
		if err != nil {
			return nil, err
		}
		result.Matches = matches
		result.ScanCount += scans
	} else {
		matches, scans, err := rawBinarySplit(ctx, sc, data, cfg)
		if err != nil {
			return nil, err
		}
		result.Matches = matches
		result.ScanCount += scans
	}

	return result, nil
}

// peAwareSplit first identifies which PE sections trigger detection,
// then narrows down within each flagged section using parallel workers
func peAwareSplit(ctx context.Context, sc scanner.Scanner, data []byte, info *pe.Info, cfg Config) ([]Match, int, error) {
	var matches []Match
	var scanCount int64

	// Phase 1: Test each section independently (parallelized)
	type sectionResult struct {
		section  pe.Section
		detected bool
	}
	sectionResults := make([]sectionResult, len(info.Sections))

	workerCount := cfg.Workers
	if workerCount <= 0 {
		workerCount = runtime.NumCPU()
	}

	// Parallel section testing
	var wg sync.WaitGroup
	sem := make(chan struct{}, workerCount)

	for i, section := range info.Sections {
		wg.Add(1)
		go func(idx int, sec pe.Section) {
			defer wg.Done()
			sem <- struct{}{}        // acquire
			defer func() { <-sem }() // release

			testData := make([]byte, len(data))
			copy(testData, data)

			for _, other := range info.Sections {
				if other.Name == sec.Name {
					continue
				}
				start := other.RawOffset
				end := start + other.RawSize
				if end > uint32(len(testData)) {
					end = uint32(len(testData))
				}
				for j := start; j < end; j++ {
					testData[j] = 0
				}
			}

			verdict, err := scanBytes(ctx, sc, testData, cfg.TempDir)
			n := atomic.AddInt64(&scanCount, 1)
			if cfg.OnScan != nil {
				cfg.OnScan(ScanEvent{
					ScanNumber: int(n),
					Section:    sec.Name,
					Phase:      "section_test",
				})
			}
			if err != nil {
				return
			}
			sectionResults[idx] = sectionResult{section: sec, detected: verdict.Detected}
		}(i, section)
	}
	wg.Wait()

	var flaggedSections []pe.Section
	for _, sr := range sectionResults {
		if sr.detected {
			flaggedSections = append(flaggedSections, sr.section)
		}
	}

	// Phase 2: Binary search within each flagged section
	// When FindAll is set, search all flagged sections in parallel
	if cfg.FindAll && len(flaggedSections) > 1 {
		type sectionMatches struct {
			matches []Match
			scans   int64
		}
		results := make([]sectionMatches, len(flaggedSections))

		var wg2 sync.WaitGroup
		for i, section := range flaggedSections {
			wg2.Add(1)
			go func(idx int, sec pe.Section) {
				defer wg2.Done()

				sectionStart := int64(sec.RawOffset)
				sectionEnd := sectionStart + int64(sec.RawSize)
				if sectionEnd > int64(len(data)) {
					sectionEnd = int64(len(data))
				}

				offsets, scans, err := binarySearchRange(ctx, sc, data, sectionStart, sectionEnd, cfg)
				if err != nil {
					return
				}

				var sm []Match
				for _, off := range offsets {
					match := Match{
						Offset:     off.Start,
						Length:     off.End - off.Start,
						Section:    sec.Name,
						ThreatName: off.ThreatName,
					}
					match.Context = buildContext(data, off.Start, off.End-off.Start, info)
					sm = append(sm, match)
				}
				results[idx] = sectionMatches{matches: sm, scans: int64(scans)}
			}(i, section)
		}
		wg2.Wait()

		for _, r := range results {
			matches = append(matches, r.matches...)
			atomic.AddInt64(&scanCount, r.scans)
		}
	} else {
		// Sequential for single section or non-FindAll
		for _, section := range flaggedSections {
			sectionStart := int64(section.RawOffset)
			sectionEnd := sectionStart + int64(section.RawSize)
			if sectionEnd > int64(len(data)) {
				sectionEnd = int64(len(data))
			}

			offsets, scans, err := binarySearchRange(ctx, sc, data, sectionStart, sectionEnd, cfg)
			atomic.AddInt64(&scanCount, int64(scans))
			if err != nil {
				continue
			}

			for _, off := range offsets {
				match := Match{
					Offset:     off.Start,
					Length:     off.End - off.Start,
					Section:    section.Name,
					ThreatName: off.ThreatName,
				}
				match.Context = buildContext(data, off.Start, off.End-off.Start, info)
				matches = append(matches, match)
			}

			if !cfg.FindAll {
				break
			}
		}
	}

	return matches, int(scanCount), nil
}

// rawBinarySplit is the classic binary search approach (non-PE-aware)
func rawBinarySplit(ctx context.Context, sc scanner.Scanner, data []byte, cfg Config) ([]Match, int, error) {
	offsets, scans, err := binarySearchRange(ctx, sc, data, 0, int64(len(data)), cfg)
	if err != nil {
		return nil, scans, err
	}

	var matches []Match
	for _, off := range offsets {
		matches = append(matches, Match{
			Offset:     off.Start,
			Length:     off.End - off.Start,
			ThreatName: off.ThreatName,
		})
	}
	return matches, scans, nil
}

type offsetRange struct {
	Start      int64
	End        int64
	ThreatName string
}

// binarySearchRange narrows down the flagged byte range within [start, end)
func binarySearchRange(ctx context.Context, sc scanner.Scanner, fullData []byte, start, end int64, cfg Config) ([]offsetRange, int, error) {
	scans := 0
	ranges := []offsetRange{}

	// Recursive binary search
	var search func(lo, hi int64) error
	search = func(lo, hi int64) error {
		if hi-lo <= int64(cfg.MinSize) {
			// We've narrowed it down enough
			ranges = append(ranges, offsetRange{Start: lo, End: hi})
			return nil
		}

		mid := lo + (hi-lo)/2

		// Test first half: original bytes [0..mid], zeroed [mid..end]
		testData := make([]byte, len(fullData))
		copy(testData, fullData)
		for i := mid; i < hi; i++ {
			testData[i] = 0
		}

		verdict, err := scanBytes(ctx, sc, testData, cfg.TempDir)
		scans++
		if cfg.OnScan != nil {
			cfg.OnScan(ScanEvent{
				ScanNumber: scans,
				Phase:      "binary_search",
				RangeLo:    lo,
				RangeHi:    hi,
			})
		}
		if err != nil {
			return err
		}

		if verdict.Detected {
			// Signature is in the first half
			return search(lo, mid)
		}

		// Test second half
		testData2 := make([]byte, len(fullData))
		copy(testData2, fullData)
		for i := lo; i < mid; i++ {
			testData2[i] = 0
		}

		verdict2, err := scanBytes(ctx, sc, testData2, cfg.TempDir)
		scans++
		if cfg.OnScan != nil {
			cfg.OnScan(ScanEvent{
				ScanNumber: scans,
				Phase:      "binary_search",
				RangeLo:    lo,
				RangeHi:    hi,
			})
		}
		if err != nil {
			return err
		}

		if verdict2.Detected {
			// Signature is in the second half
			return search(mid, hi)
		}

		// Signature spans both halves (compound signature)
		// or was eliminated — record both
		ranges = append(ranges, offsetRange{Start: lo, End: hi})
		return nil
	}

	if err := search(start, end); err != nil {
		return nil, scans, err
	}

	// Sort by offset
	sort.Slice(ranges, func(i, j int) bool {
		return ranges[i].Start < ranges[j].Start
	})

	return ranges, scans, nil
}

// scanBytes writes data to a temp file and scans it
func scanBytes(ctx context.Context, sc scanner.Scanner, data []byte, tempDir string) (*scanner.Verdict, error) {
	if tempDir == "" {
		tempDir = os.TempDir()
	}

	tmpFile, err := os.CreateTemp(tempDir, "sc-*.bin")
	if err != nil {
		return nil, err
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	if _, err := tmpFile.Write(data); err != nil {
		tmpFile.Close()
		return nil, err
	}
	tmpFile.Close()

	return sc.Scan(ctx, tmpPath)
}

// buildContext extracts human-readable context around a flagged offset
func buildContext(data []byte, offset, length int64, info *pe.Info) MatchContext {
	ctx := MatchContext{}

	// Hex dump of the flagged region (max 256 bytes shown)
	displayLen := length
	if displayLen > 256 {
		displayLen = 256
	}
	end := offset + displayLen
	if end > int64(len(data)) {
		end = int64(len(data))
	}
	ctx.HexDump = hexDump(data[offset:end], offset)

	// Extract nearby ASCII strings
	searchStart := offset - 64
	if searchStart < 0 {
		searchStart = 0
	}
	searchEnd := offset + length + 64
	if searchEnd > int64(len(data)) {
		searchEnd = int64(len(data))
	}
	ctx.NearbyStrings = extractStrings(data[searchStart:searchEnd], 6)

	// If we have PE info, map to RVA and check imports
	if info != nil {
		ctx.RVA = info.OffsetToRVA(uint32(offset))
		ctx.Imports = info.ImportsNearRVA(ctx.RVA, 0x100)
		ctx.Description = info.DescribeOffset(uint32(offset))
	}

	return ctx
}

// hexDump produces a classic hex dump with ASCII sidebar
func hexDump(data []byte, baseOffset int64) string {
	var result string
	for i := 0; i < len(data); i += 16 {
		// Offset
		result += fmt.Sprintf("%08X  ", baseOffset+int64(i))

		// Hex bytes
		for j := 0; j < 16; j++ {
			if i+j < len(data) {
				result += fmt.Sprintf("%02X ", data[i+j])
			} else {
				result += "   "
			}
			if j == 7 {
				result += " "
			}
		}

		// ASCII
		result += " |"
		for j := 0; j < 16 && i+j < len(data); j++ {
			b := data[i+j]
			if b >= 0x20 && b < 0x7F {
				result += string(b)
			} else {
				result += "."
			}
		}
		result += "|\n"
	}
	return result
}

// extractStrings finds printable ASCII strings of minimum length
func extractStrings(data []byte, minLen int) []string {
	var strings []string
	current := ""
	for _, b := range data {
		if b >= 0x20 && b < 0x7F {
			current += string(b)
		} else {
			if len(current) >= minLen {
				strings = append(strings, current)
			}
			current = ""
		}
	}
	if len(current) >= minLen {
		strings = append(strings, current)
	}

	// Deduplicate
	seen := map[string]bool{}
	unique := []string{}
	for _, s := range strings {
		if !seen[s] {
			seen[s] = true
			unique = append(unique, s)
		}
	}

	return unique
}

// FilePath returns the path of the temp directory for a scan session
func SetupTempDir() (string, func(), error) {
	dir, err := os.MkdirTemp("", "sigcheck-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() {
		os.RemoveAll(dir)
	}

	// Add exclusion for the temp dir so Defender doesn't interfere
	addExclusion(dir)

	return dir, cleanup, nil
}

func addExclusion(path string) {
	// powershell Add-MpPreference -ExclusionPath <path>
	// This requires admin, fail silently if not available
	absPath, _ := filepath.Abs(path)
	cmd := fmt.Sprintf(`Add-MpPreference -ExclusionPath "%s"`, absPath)
	_ = runPowershell(cmd)
}

func runPowershell(command string) error {
	if runtime.GOOS != "windows" {
		return fmt.Errorf("powershell not available on %s", runtime.GOOS)
	}
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", command)
	return cmd.Run()
}
