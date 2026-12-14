package pe

import (
	"encoding/binary"
	"testing"
)

// buildMinimalPE creates a minimal valid PE for testing
func buildMinimalPE(is64 bool, sections []Section) []byte {
	// DOS header (64 bytes) + PE signature (4) + COFF header (20) + Optional header + Section headers
	optHeaderSize := 112 // PE32
	magic := uint16(0x10B)
	if is64 {
		optHeaderSize = 128 // PE32+
		magic = 0x20B
	}

	peOffset := uint32(64) // right after DOS header
	sectionTableOffset := int(peOffset) + 4 + 20 + optHeaderSize
	totalSize := sectionTableOffset + len(sections)*40

	// Make sure we have enough space for section data
	maxEnd := totalSize
	for _, s := range sections {
		end := int(s.RawOffset + s.RawSize)
		if end > maxEnd {
			maxEnd = end
		}
	}

	data := make([]byte, maxEnd)

	// DOS header
	data[0] = 'M'
	data[1] = 'Z'
	binary.LittleEndian.PutUint32(data[0x3C:], peOffset)

	// PE signature
	data[peOffset] = 'P'
	data[peOffset+1] = 'E'
	data[peOffset+2] = 0
	data[peOffset+3] = 0

	// COFF header
	coffOff := peOffset + 4
	if is64 {
		binary.LittleEndian.PutUint16(data[coffOff:], 0x8664) // AMD64
	} else {
		binary.LittleEndian.PutUint16(data[coffOff:], 0x14C) // i386
	}
	binary.LittleEndian.PutUint16(data[coffOff+2:], uint16(len(sections)))
	binary.LittleEndian.PutUint16(data[coffOff+16:], uint16(optHeaderSize))

	// Optional header
	optOff := coffOff + 20
	binary.LittleEndian.PutUint16(data[optOff:], magic)
	// Entry point
	binary.LittleEndian.PutUint32(data[optOff+16:], 0x1000)
	// Image base
	if is64 {
		binary.LittleEndian.PutUint64(data[optOff+24:], 0x140000000)
	} else {
		binary.LittleEndian.PutUint32(data[optOff+28:], 0x400000)
	}

	// Section headers
	secOff := uint32(sectionTableOffset)
	for i, s := range sections {
		off := secOff + uint32(i)*40
		copy(data[off:off+8], []byte(s.Name+"\x00\x00\x00\x00\x00\x00\x00\x00")[:8])
		binary.LittleEndian.PutUint32(data[off+8:], s.VirtualSize)
		binary.LittleEndian.PutUint32(data[off+12:], s.VirtualAddress)
		binary.LittleEndian.PutUint32(data[off+16:], s.RawSize)
		binary.LittleEndian.PutUint32(data[off+20:], s.RawOffset)
		binary.LittleEndian.PutUint32(data[off+36:], s.Characteristics)
	}

	return data
}

func TestParseMZHeader(t *testing.T) {
	// No MZ header
	_, err := Parse([]byte("not a PE file at all, just random data here"))
	if err == nil {
		t.Fatal("expected error for non-PE data")
	}
	// Should get some error (either "no MZ header" or "too small" depending on data length)
	if err.Error() == "" {
		t.Fatal("expected non-empty error message")
	}
}

func TestParseTooSmall(t *testing.T) {
	_, err := Parse([]byte{0x4D, 0x5A})
	if err == nil {
		t.Fatal("expected error for file too small")
	}
}

func TestParse64Bit(t *testing.T) {
	sections := []Section{
		{Name: ".text", VirtualAddress: 0x1000, VirtualSize: 0x200, RawOffset: 0x200, RawSize: 0x200, Characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ},
		{Name: ".data", VirtualAddress: 0x2000, VirtualSize: 0x100, RawOffset: 0x400, RawSize: 0x100, Characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE},
	}
	data := buildMinimalPE(true, sections)

	info, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if !info.Is64Bit {
		t.Error("expected 64-bit PE")
	}
	if len(info.Sections) != 2 {
		t.Fatalf("expected 2 sections, got %d", len(info.Sections))
	}
	if info.Sections[0].Name != ".text" {
		t.Errorf("expected .text, got %s", info.Sections[0].Name)
	}
	if info.Sections[1].Name != ".data" {
		t.Errorf("expected .data, got %s", info.Sections[1].Name)
	}
	if info.EntryPoint != 0x1000 {
		t.Errorf("expected entry point 0x1000, got 0x%X", info.EntryPoint)
	}
	if info.ImageBase != 0x140000000 {
		t.Errorf("expected image base 0x140000000, got 0x%X", info.ImageBase)
	}
}

func TestParse32Bit(t *testing.T) {
	sections := []Section{
		{Name: ".text", VirtualAddress: 0x1000, VirtualSize: 0x200, RawOffset: 0x200, RawSize: 0x200, Characteristics: IMAGE_SCN_CNT_CODE},
	}
	data := buildMinimalPE(false, sections)

	info, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if info.Is64Bit {
		t.Error("expected 32-bit PE")
	}
	if info.ImageBase != 0x400000 {
		t.Errorf("expected image base 0x400000, got 0x%X", info.ImageBase)
	}
}

func TestOffsetToRVA(t *testing.T) {
	sections := []Section{
		{Name: ".text", VirtualAddress: 0x1000, VirtualSize: 0x200, RawOffset: 0x200, RawSize: 0x200},
		{Name: ".data", VirtualAddress: 0x2000, VirtualSize: 0x100, RawOffset: 0x400, RawSize: 0x100},
	}
	data := buildMinimalPE(true, sections)
	info, _ := Parse(data)

	tests := []struct {
		offset   uint32
		expected uint32
	}{
		{0x200, 0x1000},  // Start of .text
		{0x280, 0x1080},  // Inside .text
		{0x400, 0x2000},  // Start of .data
		{0x50, 0x50},     // In headers, fallback
	}

	for _, tt := range tests {
		rva := info.OffsetToRVA(tt.offset)
		if rva != tt.expected {
			t.Errorf("OffsetToRVA(0x%X) = 0x%X, want 0x%X", tt.offset, rva, tt.expected)
		}
	}
}

func TestRVAToOffset(t *testing.T) {
	sections := []Section{
		{Name: ".text", VirtualAddress: 0x1000, VirtualSize: 0x200, RawOffset: 0x200, RawSize: 0x200},
	}
	data := buildMinimalPE(true, sections)
	info, _ := Parse(data)

	offset := info.RVAToOffset(0x1080)
	if offset != 0x280 {
		t.Errorf("RVAToOffset(0x1080) = 0x%X, want 0x280", offset)
	}
}

func TestSectionAtOffset(t *testing.T) {
	sections := []Section{
		{Name: ".text", VirtualAddress: 0x1000, VirtualSize: 0x200, RawOffset: 0x200, RawSize: 0x200},
		{Name: ".data", VirtualAddress: 0x2000, VirtualSize: 0x100, RawOffset: 0x400, RawSize: 0x100},
	}
	data := buildMinimalPE(true, sections)
	info, _ := Parse(data)

	s := info.SectionAtOffset(0x300)
	if s == nil || s.Name != ".text" {
		t.Error("expected .text section at offset 0x300")
	}

	s = info.SectionAtOffset(0x420)
	if s == nil || s.Name != ".data" {
		t.Error("expected .data section at offset 0x420")
	}

	s = info.SectionAtOffset(0x10)
	if s != nil {
		t.Error("expected nil for offset in headers")
	}
}

func TestDescribeOffset(t *testing.T) {
	sections := []Section{
		{Name: ".text", VirtualAddress: 0x1000, VirtualSize: 0x200, RawOffset: 0x200, RawSize: 0x200,
			Characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ},
	}
	data := buildMinimalPE(true, sections)
	info, _ := Parse(data)

	desc := info.DescribeOffset(0x200)
	if desc == "" {
		t.Error("expected non-empty description")
	}

	// Should mention CODE and EXECUTE
	if !contains(desc, "CODE") || !contains(desc, "EXECUTE") {
		t.Errorf("description should mention CODE and EXECUTE: %s", desc)
	}

	// Headers
	desc = info.DescribeOffset(0x10)
	if !contains(desc, "PE Headers") {
		t.Errorf("expected PE Headers description, got: %s", desc)
	}
}

func TestSectionSummary(t *testing.T) {
	sections := []Section{
		{Name: ".text", VirtualAddress: 0x1000, VirtualSize: 0x200, RawOffset: 0x200, RawSize: 0x200},
	}
	data := buildMinimalPE(true, sections)
	info, _ := Parse(data)

	summary := info.SectionSummary()
	if summary == "" {
		t.Error("expected non-empty summary")
	}
	if !contains(summary, ".text") {
		t.Error("summary should contain section name")
	}
	if !contains(summary, "PE32+") {
		t.Error("summary should indicate 64-bit PE")
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && searchSubstring(s, substr)
}

func searchSubstring(s, sub string) bool {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
