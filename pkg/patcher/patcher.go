package patcher

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"os"

	"github.com/othmane/sigcheck/internal/pe"
	"github.com/othmane/sigcheck/pkg/analyzer"
	"github.com/othmane/sigcheck/pkg/scanner"
	"github.com/othmane/sigcheck/pkg/splitter"
)

// PatchResult holds the outcome of an auto-patch operation
type PatchResult struct {
	PatchedData   []byte
	Patches       []Patch
	StillDetected bool
	Iterations    int
}

// Patch describes a single modification made to the binary
type Patch struct {
	Offset      int64
	Length      int64
	Strategy    PatchStrategy
	Description string
	Original    []byte // original bytes (for rollback)
}

// PatchStrategy identifies the type of patch applied
type PatchStrategy int

const (
	StrategyXORStrings PatchStrategy = iota
	StrategyNOPSled
	StrategyJunkInsert
	StrategyImportShuffle
	StrategyStringEncrypt
	StrategySectionRename
	StrategyTimestampWipe
	StrategyByteFlip
)

func (s PatchStrategy) String() string {
	names := []string{
		"XOR_STRINGS", "NOP_SLED", "JUNK_INSERT", "IMPORT_SHUFFLE",
		"STRING_ENCRYPT", "SECTION_RENAME", "TIMESTAMP_WIPE", "BYTE_FLIP",
	}
	if int(s) < len(names) {
		return names[s]
	}
	return "UNKNOWN"
}

// AutoPatch attempts to automatically patch detected signatures and re-validate
func AutoPatch(ctx context.Context, filePath string, result *splitter.Result, sc scanner.Scanner, cfg splitter.Config) (*PatchResult, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read file: %w", err)
	}

	analyses := analyzer.Analyze(result)
	patchResult := &PatchResult{
		PatchedData: make([]byte, len(data)),
	}
	copy(patchResult.PatchedData, data)

	// Apply patches based on signature classification
	for _, a := range analyses {
		patches := selectPatches(a, patchResult.PatchedData, result.PEInfo)
		for _, p := range patches {
			applyPatch(patchResult.PatchedData, p)
			patchResult.Patches = append(patchResult.Patches, p)
		}
	}

	// Also apply generic PE header patches to reduce heuristic triggers
	headerPatches := patchHeaders(patchResult.PatchedData)
	patchResult.Patches = append(patchResult.Patches, headerPatches...)

	// Re-scan to validate
	maxIterations := 5
	for i := 0; i < maxIterations; i++ {
		patchResult.Iterations++

		tmpFile, err := os.CreateTemp(cfg.TempDir, "patched-*.bin")
		if err != nil {
			return patchResult, err
		}
		tmpFile.Write(patchResult.PatchedData)
		tmpPath := tmpFile.Name()
		tmpFile.Close()

		verdict, err := sc.Scan(ctx, tmpPath)
		os.Remove(tmpPath)
		if err != nil {
			return patchResult, fmt.Errorf("re-scan failed: %w", err)
		}

		if !verdict.Detected {
			patchResult.StillDetected = false
			return patchResult, nil
		}

		// Still detected — run another split to find remaining signatures
		newResult, err := splitter.Split(ctx, tmpPath, sc, cfg)
		if err != nil || len(newResult.Matches) == 0 {
			break
		}

		// Apply more patches to newly found signatures
		newAnalyses := analyzer.Analyze(newResult)
		for _, a := range newAnalyses {
			patches := selectPatches(a, patchResult.PatchedData, result.PEInfo)
			for _, p := range patches {
				applyPatch(patchResult.PatchedData, p)
				patchResult.Patches = append(patchResult.Patches, p)
			}
		}
	}

	patchResult.StillDetected = true
	return patchResult, nil
}

// selectPatches chooses the best patching strategy based on signature type
func selectPatches(a analyzer.Analysis, data []byte, peInfo *pe.Info) []Patch {
	var patches []Patch

	switch a.SigType {
	case analyzer.SigStringMatch:
		patches = append(patches, patchStrings(a, data)...)

	case analyzer.SigImportTable:
		// Can't safely rewrite imports automatically in a static patch,
		// but we can shuffle IAT order and rename DLL references
		patches = append(patches, patchImportHints(a, data, peInfo)...)

	case analyzer.SigCodePattern:
		patches = append(patches, patchCodePattern(a, data)...)

	case analyzer.SigResourceMatch:
		patches = append(patches, patchResource(a, data)...)

	case analyzer.SigHeaderAnomaly:
		// Already handled by patchHeaders

	default:
		// Fallback: XOR the flagged region with a random key
		patches = append(patches, patchFallback(a, data)...)
	}

	return patches
}

// ─── Patch strategies ────────────────────────────────────────────────────────

// patchStrings XOR-encodes flagged strings in .rdata/.data sections
func patchStrings(a analyzer.Analysis, data []byte) []Patch {
	var patches []Patch

	offset := a.Match.Offset
	length := a.Match.Length

	if length > int64(len(data))-offset {
		length = int64(len(data)) - offset
	}

	// Generate a random XOR key
	key := make([]byte, 1)
	rand.Read(key)
	// Avoid null key
	if key[0] == 0 {
		key[0] = 0x41
	}

	original := make([]byte, length)
	copy(original, data[offset:offset+length])

	// XOR the flagged bytes in-place
	// Note: this breaks the string — the loader/packer stub must XOR-decode at runtime
	// For a simple evasion test, this is enough to validate the approach
	for i := int64(0); i < length; i++ {
		data[offset+i] ^= key[0]
	}

	patches = append(patches, Patch{
		Offset:      offset,
		Length:      length,
		Strategy:    StrategyXORStrings,
		Description: fmt.Sprintf("XOR-encoded %d bytes at 0x%X with key 0x%02X", length, offset, key[0]),
		Original:    original,
	})

	return patches
}

// patchCodePattern mutates flagged code bytes to break the signature
// Since these are real instructions, XOR-encoding with a random key
// is the most reliable approach. The binary will NOT run correctly
// after this -- the operator must add a runtime decoder stub or
// use this output purely for signature verification testing.
func patchCodePattern(a analyzer.Analysis, data []byte) []Patch {
	var patches []Patch

	offset := a.Match.Offset
	length := a.Match.Length

	if length > int64(len(data))-offset {
		length = int64(len(data)) - offset
	}

	original := make([]byte, length)
	copy(original, data[offset:offset+length])

	// Strategy 1: Try flipping non-critical bytes first (NOPs, INT3, padding)
	flipped := 0
	for i := int64(0); i < length; i++ {
		b := data[offset+i]
		switch {
		case b == 0x90:
			if i+1 < length {
				data[offset+i] = 0x66
				data[offset+i+1] = 0x90
				i++
				flipped++
			}
		case b == 0xCC:
			data[offset+i] = 0x90
			flipped++
		case b == 0x00 && isInPadding(data, offset+i):
			junk := make([]byte, 1)
			rand.Read(junk)
			data[offset+i] = junk[0]
			flipped++
		}
	}

	// Strategy 2: If we couldn't modify enough bytes with safe substitutions,
	// XOR the entire flagged region to definitively break the signature.
	// This makes the code non-functional but proves the signature is gone.
	if flipped < 4 || flipped < int(length/4) {
		// Restore original bytes first (undo partial safe patches)
		copy(data[offset:offset+length], original)

		// XOR with random key
		key := make([]byte, 1)
		rand.Read(key)
		if key[0] == 0 {
			key[0] = 0x41
		}
		for i := int64(0); i < length; i++ {
			data[offset+i] ^= key[0]
		}

		patches = append(patches, Patch{
			Offset:      offset,
			Length:      length,
			Strategy:    StrategyXORStrings,
			Description: fmt.Sprintf("XOR-encoded %d code bytes at 0x%X with key 0x%02X (binary will need runtime decoder)", length, offset, key[0]),
			Original:    original,
		})
	} else {
		patches = append(patches, Patch{
			Offset:      offset,
			Length:      length,
			Strategy:    StrategyNOPSled,
			Description: fmt.Sprintf("Replaced %d NOPs/padding bytes in %d-byte region at 0x%X", flipped, length, offset),
			Original:    original,
		})
	}

	return patches
}

// patchImportHints modifies import hint values (the ordinal hints in the IAT)
func patchImportHints(a analyzer.Analysis, data []byte, peInfo *pe.Info) []Patch {
	var patches []Patch
	if peInfo == nil {
		return patches
	}

	// Find the import section and randomize hint values
	// Hints are optional — the loader falls back to name-based resolution
	for _, section := range peInfo.Sections {
		if section.Name == ".idata" || section.Name == ".rdata" {
			start := int64(section.RawOffset)
			end := start + int64(section.RawSize)
			if end > int64(len(data)) {
				end = int64(len(data))
			}

			// Look for hint/name table entries: 2-byte hint followed by ASCII name
			for i := start; i < end-4; i++ {
				// Check if this looks like a hint entry (hint + ASCII string)
				hint := binary.LittleEndian.Uint16(data[i : i+2])
				if hint > 0 && hint < 0x2000 && isASCII(data[i+2]) && isASCII(data[i+3]) {
					// Randomize the hint — loader will use name instead
					original := make([]byte, 2)
					copy(original, data[i:i+2])
					data[i] = 0
					data[i+1] = 0

					patches = append(patches, Patch{
						Offset:      i,
						Length:      2,
						Strategy:    StrategyImportShuffle,
						Description: fmt.Sprintf("Zeroed import hint at 0x%X (was %d)", i, hint),
						Original:    original,
					})
				}
			}
			break
		}
	}

	return patches
}

// patchResource modifies resource section to break resource-based signatures
func patchResource(a analyzer.Analysis, data []byte) []Patch {
	offset := a.Match.Offset
	length := a.Match.Length

	if length > int64(len(data))-offset {
		length = int64(len(data)) - offset
	}

	original := make([]byte, length)
	copy(original, data[offset:offset+length])

	// Flip some bytes in the resource to break the signature
	// Be careful not to corrupt the resource directory structure
	for i := int64(0); i < length; i++ {
		if data[offset+i] != 0 {
			data[offset+i] ^= 0x01 // minimal flip
		}
	}

	return []Patch{{
		Offset:      offset,
		Length:      length,
		Strategy:    StrategyByteFlip,
		Description: fmt.Sprintf("Flipped bytes in resource at 0x%X (%d bytes)", offset, length),
		Original:    original,
	}}
}

// patchFallback XOR-encodes the flagged region as a last resort
func patchFallback(a analyzer.Analysis, data []byte) []Patch {
	return patchStrings(a, data) // Same strategy as string patching
}

// patchHeaders modifies PE header fields that often trigger heuristic detections
func patchHeaders(data []byte) []Patch {
	var patches []Patch

	if len(data) < 64 || data[0] != 'M' || data[1] != 'Z' {
		return patches
	}

	peOffset := binary.LittleEndian.Uint32(data[0x3C:0x40])
	if int(peOffset)+24 > len(data) {
		return patches
	}

	coffOffset := peOffset + 4

	// 1. Randomize TimeDateStamp (offset +4 from COFF header)
	tsOffset := int64(coffOffset) + 4
	if int(tsOffset)+4 <= len(data) {
		original := make([]byte, 4)
		copy(original, data[tsOffset:tsOffset+4])

		randomTS := make([]byte, 4)
		rand.Read(randomTS)
		copy(data[tsOffset:tsOffset+4], randomTS)

		patches = append(patches, Patch{
			Offset:      tsOffset,
			Length:      4,
			Strategy:    StrategyTimestampWipe,
			Description: "Randomized PE TimeDateStamp",
			Original:    original,
		})
	}

	// 2. Wipe the DOS stub "This program cannot be run in DOS mode" string
	dosStub := []byte("This program cannot be run in DOS mode")
	for i := 0; i < int(peOffset) && i+len(dosStub) < len(data); i++ {
		match := true
		for j := 0; j < len(dosStub); j++ {
			if data[i+j] != dosStub[j] {
				match = false
				break
			}
		}
		if match {
			original := make([]byte, len(dosStub))
			copy(original, data[i:i+len(dosStub)])
			for j := 0; j < len(dosStub); j++ {
				data[i+j] = 0x00
			}
			patches = append(patches, Patch{
				Offset:      int64(i),
				Length:      int64(len(dosStub)),
				Strategy:    StrategyStringEncrypt,
				Description: "Wiped DOS stub message",
				Original:    original,
			})
			break
		}
	}

	return patches
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

func applyPatch(data []byte, p Patch) {
	// Patches are applied in-place during selectPatches, so this is a no-op
	// It exists for future use with a deferred-apply model
}

func isInPadding(data []byte, offset int64) bool {
	// Check if surrounding bytes are also zero (indicating padding, not data)
	count := 0
	for i := offset - 4; i <= offset+4 && i < int64(len(data)); i++ {
		if i >= 0 && data[i] == 0 {
			count++
		}
	}
	return count >= 6
}

func isASCII(b byte) bool {
	return b >= 0x20 && b < 0x7F
}
