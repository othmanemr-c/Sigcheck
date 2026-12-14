package pe

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// Info holds parsed PE structure data
type Info struct {
	Is64Bit    bool
	Sections   []Section
	Imports    []Import
	EntryPoint uint32
	ImageBase  uint64
	raw        []byte
}

type Section struct {
	Name           string
	VirtualAddress uint32
	VirtualSize    uint32
	RawOffset      uint32
	RawSize        uint32
	Characteristics uint32
}

type Import struct {
	DLL      string
	Function string
	RVA      uint32
}

// SectionFlags for human-readable output
const (
	IMAGE_SCN_CNT_CODE               = 0x00000020
	IMAGE_SCN_CNT_INITIALIZED_DATA   = 0x00000040
	IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080
	IMAGE_SCN_MEM_EXECUTE            = 0x20000000
	IMAGE_SCN_MEM_READ               = 0x40000000
	IMAGE_SCN_MEM_WRITE              = 0x80000000
)

// Parse extracts PE structure from raw bytes
func Parse(data []byte) (*Info, error) {
	if len(data) < 64 {
		return nil, fmt.Errorf("file too small for PE")
	}

	// Check MZ header
	if data[0] != 'M' || data[1] != 'Z' {
		return nil, fmt.Errorf("not a PE file (no MZ header)")
	}

	// Get PE header offset from e_lfanew (offset 0x3C)
	peOffset := binary.LittleEndian.Uint32(data[0x3C:0x40])
	if int(peOffset)+4 > len(data) {
		return nil, fmt.Errorf("invalid PE offset")
	}

	// Check PE signature
	if data[peOffset] != 'P' || data[peOffset+1] != 'E' || data[peOffset+2] != 0 || data[peOffset+3] != 0 {
		return nil, fmt.Errorf("invalid PE signature")
	}

	info := &Info{raw: data}

	// COFF header starts at peOffset + 4
	coffOffset := peOffset + 4
	machine := binary.LittleEndian.Uint16(data[coffOffset : coffOffset+2])
	numSections := binary.LittleEndian.Uint16(data[coffOffset+2 : coffOffset+4])
	optHeaderSize := binary.LittleEndian.Uint16(data[coffOffset+16 : coffOffset+18])

	// Determine 32-bit vs 64-bit from optional header magic
	optOffset := coffOffset + 20
	if int(optOffset)+2 > len(data) {
		return nil, fmt.Errorf("truncated optional header")
	}
	magic := binary.LittleEndian.Uint16(data[optOffset : optOffset+2])
	info.Is64Bit = (magic == 0x20B) // PE32+

	_ = machine // available for future use

	// Parse entry point and image base
	if info.Is64Bit {
		info.EntryPoint = binary.LittleEndian.Uint32(data[optOffset+16 : optOffset+20])
		info.ImageBase = binary.LittleEndian.Uint64(data[optOffset+24 : optOffset+32])
	} else {
		info.EntryPoint = binary.LittleEndian.Uint32(data[optOffset+16 : optOffset+20])
		info.ImageBase = uint64(binary.LittleEndian.Uint32(data[optOffset+28 : optOffset+32]))
	}

	// Parse sections
	sectionOffset := optOffset + uint32(optHeaderSize)
	for i := uint16(0); i < numSections; i++ {
		off := sectionOffset + uint32(i)*40
		if int(off)+40 > len(data) {
			break
		}

		nameBytes := data[off : off+8]
		name := strings.TrimRight(string(nameBytes), "\x00")

		section := Section{
			Name:            name,
			VirtualSize:     binary.LittleEndian.Uint32(data[off+8 : off+12]),
			VirtualAddress:  binary.LittleEndian.Uint32(data[off+12 : off+16]),
			RawSize:         binary.LittleEndian.Uint32(data[off+16 : off+20]),
			RawOffset:       binary.LittleEndian.Uint32(data[off+20 : off+24]),
			Characteristics: binary.LittleEndian.Uint32(data[off+36 : off+40]),
		}
		info.Sections = append(info.Sections, section)
	}

	return info, nil
}

// OffsetToRVA converts a file offset to a relative virtual address
func (info *Info) OffsetToRVA(offset uint32) uint32 {
	for _, s := range info.Sections {
		if offset >= s.RawOffset && offset < s.RawOffset+s.RawSize {
			return s.VirtualAddress + (offset - s.RawOffset)
		}
	}
	return offset // Fallback: return as-is (probably in headers)
}

// RVAToOffset converts an RVA back to a file offset
func (info *Info) RVAToOffset(rva uint32) uint32 {
	for _, s := range info.Sections {
		if rva >= s.VirtualAddress && rva < s.VirtualAddress+s.VirtualSize {
			return s.RawOffset + (rva - s.VirtualAddress)
		}
	}
	return rva
}

// SectionAtOffset returns which section contains a given file offset
func (info *Info) SectionAtOffset(offset uint32) *Section {
	for i, s := range info.Sections {
		if offset >= s.RawOffset && offset < s.RawOffset+s.RawSize {
			return &info.Sections[i]
		}
	}
	return nil
}

// ImportsNearRVA returns import names near a given RVA (within delta bytes)
func (info *Info) ImportsNearRVA(rva uint32, delta uint32) []string {
	var result []string
	for _, imp := range info.Imports {
		if imp.RVA >= rva-delta && imp.RVA <= rva+delta {
			result = append(result, fmt.Sprintf("%s!%s (RVA: 0x%X)", imp.DLL, imp.Function, imp.RVA))
		}
	}
	return result
}

// DescribeOffset provides a human-readable description of what lives at an offset
func (info *Info) DescribeOffset(offset uint32) string {
	section := info.SectionAtOffset(offset)
	if section == nil {
		if offset < info.Sections[0].RawOffset {
			return "PE Headers (DOS/COFF/Optional)"
		}
		return "Outside mapped sections"
	}

	desc := fmt.Sprintf("Section: %s", section.Name)

	chars := section.Characteristics
	var flags []string
	if chars&IMAGE_SCN_CNT_CODE != 0 {
		flags = append(flags, "CODE")
	}
	if chars&IMAGE_SCN_CNT_INITIALIZED_DATA != 0 {
		flags = append(flags, "INITIALIZED_DATA")
	}
	if chars&IMAGE_SCN_MEM_EXECUTE != 0 {
		flags = append(flags, "EXECUTE")
	}
	if chars&IMAGE_SCN_MEM_READ != 0 {
		flags = append(flags, "READ")
	}
	if chars&IMAGE_SCN_MEM_WRITE != 0 {
		flags = append(flags, "WRITE")
	}

	if len(flags) > 0 {
		desc += fmt.Sprintf(" [%s]", strings.Join(flags, "|"))
	}

	rva := info.OffsetToRVA(offset)
	desc += fmt.Sprintf(" -- RVA: 0x%08X, VA: 0x%08X", rva, uint64(rva)+info.ImageBase)

	return desc
}

// SectionSummary returns a formatted summary of all PE sections
func (info *Info) SectionSummary() string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("PE Type: %s\n", map[bool]string{true: "PE32+ (64-bit)", false: "PE32 (32-bit)"}[info.Is64Bit]))
	sb.WriteString(fmt.Sprintf("Entry Point RVA: 0x%08X\n", info.EntryPoint))
	sb.WriteString(fmt.Sprintf("Image Base: 0x%X\n\n", info.ImageBase))
	sb.WriteString(fmt.Sprintf("%-10s %-12s %-12s %-12s %-12s\n", "Name", "VirtAddr", "VirtSize", "RawOffset", "RawSize"))
	sb.WriteString(strings.Repeat("-", 60) + "\n")

	for _, s := range info.Sections {
		sb.WriteString(fmt.Sprintf("%-10s 0x%08X   0x%08X   0x%08X   0x%08X\n",
			s.Name, s.VirtualAddress, s.VirtualSize, s.RawOffset, s.RawSize))
	}
	return sb.String()
}
