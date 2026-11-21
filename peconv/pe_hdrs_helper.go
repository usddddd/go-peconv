package peconv

// pe_hdrs_helper.go — core PE header parsing (port of pe_hdrs_helper.cpp / .h)
//
// All functions accept a raw []byte that may represent either a raw (on-disk)
// PE file or a virtually-mapped one.  They never modify the slice.

import (
	"bytes"
	"encoding/binary"
)

// ------------------------------------------------------------------ basics

// GetNTHdrsOffset returns the byte offset of the PE signature ("PE\0\0") within
// buf, or -1 if the buffer is not a valid PE image.
func GetNTHdrsOffset(buf []byte) int {
	if len(buf) < 0x40 {
		return -1
	}
	if le.Uint16(buf[0:]) != MZMagic {
		return -1
	}
	lfanew := int(le.Uint32(buf[0x3C:]))
	if lfanew < 0 || lfanew+4 > len(buf) {
		return -1
	}
	if le.Uint32(buf[lfanew:]) != PEMagic {
		return -1
	}
	return lfanew
}

// Is64Bit returns true when the optional-header magic is PE32+ (0x020B).
// Returns false for PE32 (0x010B) or if the buffer is not a valid PE.
func Is64Bit(buf []byte) bool {
	off := GetNTHdrsOffset(buf)
	if off < 0 {
		return false
	}
	// FileHeader is 20 bytes; OptionalHeader starts right after.
	optOff := off + 4 + 20
	if optOff+2 > len(buf) {
		return false
	}
	return le.Uint16(buf[optOff:]) == OPT64Magic
}

// ------------------------------------------------------------------ optional-header accessors

// getOptOff returns the byte offset of the optional header, or -1.
func getOptOff(buf []byte) int {
	off := GetNTHdrsOffset(buf)
	if off < 0 {
		return -1
	}
	return off + 4 + 20 // sizeof PE sig + sizeof FileHeader
}

// GetFileHeader returns a copy of the FileHeader, or nil.
func GetFileHeader(buf []byte) *FileHeader {
	off := GetNTHdrsOffset(buf)
	if off < 0 {
		return nil
	}
	fhOff := off + 4
	if fhOff+20 > len(buf) {
		return nil
	}
	var fh FileHeader
	if err := binary.Read(bytes.NewReader(buf[fhOff:]), le, &fh); err != nil {
		return nil
	}
	return &fh
}

// GetOptionalHeader32 returns a copy of the 32-bit optional header, or nil.
func GetOptionalHeader32(buf []byte) *OptionalHeader32 {
	if Is64Bit(buf) {
		return nil
	}
	off := getOptOff(buf)
	if off < 0 {
		return nil
	}
	var oh OptionalHeader32
	if err := binary.Read(bytes.NewReader(buf[off:]), le, &oh); err != nil {
		return nil
	}
	return &oh
}

// GetOptionalHeader64 returns a copy of the 64-bit optional header, or nil.
func GetOptionalHeader64(buf []byte) *OptionalHeader64 {
	if !Is64Bit(buf) {
		return nil
	}
	off := getOptOff(buf)
	if off < 0 {
		return nil
	}
	var oh OptionalHeader64
	if err := binary.Read(bytes.NewReader(buf[off:]), le, &oh); err != nil {
		return nil
	}
	return &oh
}

// GetImageSize returns SizeOfImage from the optional header, or 0.
func GetImageSize(buf []byte) uint32 {
	if Is64Bit(buf) {
		oh := GetOptionalHeader64(buf)
		if oh == nil {
			return 0
		}
		return oh.SizeOfImage
	}
	oh := GetOptionalHeader32(buf)
	if oh == nil {
		return 0
	}
	return oh.SizeOfImage
}

// GetImageBase returns ImageBase as uint64 (works for both 32- and 64-bit).
func GetImageBase(buf []byte) uint64 {
	if Is64Bit(buf) {
		oh := GetOptionalHeader64(buf)
		if oh == nil {
			return 0
		}
		return oh.ImageBase
	}
	oh := GetOptionalHeader32(buf)
	if oh == nil {
		return 0
	}
	return uint64(oh.ImageBase)
}

// GetEntryPointRVA returns AddressOfEntryPoint, or 0.
func GetEntryPointRVA(buf []byte) uint32 {
	if Is64Bit(buf) {
		oh := GetOptionalHeader64(buf)
		if oh == nil {
			return 0
		}
		return oh.AddressOfEntryPoint
	}
	oh := GetOptionalHeader32(buf)
	if oh == nil {
		return 0
	}
	return oh.AddressOfEntryPoint
}

// GetSizeOfHeaders returns SizeOfHeaders, or 0.
func GetSizeOfHeaders(buf []byte) uint32 {
	if Is64Bit(buf) {
		oh := GetOptionalHeader64(buf)
		if oh == nil {
			return 0
		}
		return oh.SizeOfHeaders
	}
	oh := GetOptionalHeader32(buf)
	if oh == nil {
		return 0
	}
	return oh.SizeOfHeaders
}

// GetSectionAlignment returns SectionAlignment, or PageSize as fallback.
func GetSectionAlignment(buf []byte) uint32 {
	if Is64Bit(buf) {
		oh := GetOptionalHeader64(buf)
		if oh != nil && oh.SectionAlignment != 0 {
			return oh.SectionAlignment
		}
	} else {
		oh := GetOptionalHeader32(buf)
		if oh != nil && oh.SectionAlignment != 0 {
			return oh.SectionAlignment
		}
	}
	return PageSize
}

// GetFileAlignment returns FileAlignment, or 0x200 as fallback.
func GetFileAlignment(buf []byte) uint32 {
	if Is64Bit(buf) {
		oh := GetOptionalHeader64(buf)
		if oh != nil && oh.FileAlignment != 0 {
			return oh.FileAlignment
		}
	} else {
		oh := GetOptionalHeader32(buf)
		if oh != nil && oh.FileAlignment != 0 {
			return oh.FileAlignment
		}
	}
	return 0x200
}

// ------------------------------------------------------------------ section helpers

// sectionsOffset returns the byte offset of the first section header, or -1.
func sectionsOffset(buf []byte) int {
	ntOff := GetNTHdrsOffset(buf)
	if ntOff < 0 {
		return -1
	}
	fh := GetFileHeader(buf)
	if fh == nil {
		return -1
	}
	// NTHdrs offset + 4 (PE sig) + 20 (FileHeader) + SizeOfOptionalHeader
	return ntOff + 4 + 20 + int(fh.SizeOfOptionalHeader)
}

// GetSectionsCount returns NumberOfSections from the FileHeader.
func GetSectionsCount(buf []byte) int {
	fh := GetFileHeader(buf)
	if fh == nil {
		return 0
	}
	return int(fh.NumberOfSections)
}

// GetSectionHeader returns a copy of section header i (0-based), or nil.
func GetSectionHeader(buf []byte, i int) *SectionHeader {
	secOff := sectionsOffset(buf)
	if secOff < 0 {
		return nil
	}
	off := secOff + i*ImageSizeofSectionHeader
	if off+ImageSizeofSectionHeader > len(buf) {
		return nil
	}
	var sh SectionHeader
	if err := binary.Read(bytes.NewReader(buf[off:]), le, &sh); err != nil {
		return nil
	}
	return &sh
}

// SectionName returns the Name field of a SectionHeader as a Go string
// (strips trailing NUL bytes).
func SectionName(sh *SectionHeader) string {
	end := 8
	for end > 0 && sh.Name[end-1] == 0 {
		end--
	}
	return string(sh.Name[:end])
}

// FindSectionByName returns the first section header whose name matches, or nil.
func FindSectionByName(buf []byte, name string) *SectionHeader {
	n := GetSectionsCount(buf)
	for i := 0; i < n; i++ {
		sh := GetSectionHeader(buf, i)
		if sh == nil {
			break
		}
		if SectionName(sh) == name {
			return sh
		}
	}
	return nil
}

// GetVirtualSectionSize returns the effective virtual size of a section:
// uses VirtualSize when non-zero, otherwise SizeOfRawData.
// When aligned is true the result is rounded up to SectionAlignment.
func GetVirtualSectionSize(buf []byte, sh *SectionHeader, aligned bool) uint32 {
	size := sh.VirtualSize
	if size == 0 {
		size = sh.SizeOfRawData
	}
	if aligned {
		size = RoundUpToUnit(size, GetSectionAlignment(buf))
	}
	return size
}

// CalcPESize computes the minimum buffer size needed to hold the PE image
// (highest section end, rounded up to FileAlignment), mirroring
// calc_pe_size in pe_hdrs_helper.cpp.
func CalcPESize(buf []byte) uint32 {
	n := GetSectionsCount(buf)
	if n == 0 {
		return GetSizeOfHeaders(buf)
	}
	fileAlign := GetFileAlignment(buf)
	var maxEnd uint32
	for i := 0; i < n; i++ {
		sh := GetSectionHeader(buf, i)
		if sh == nil {
			break
		}
		if sh.PointerToRawData == 0 || sh.SizeOfRawData == 0 {
			continue
		}
		end := sh.PointerToRawData + sh.SizeOfRawData
		end = RoundUpToUnit(end, fileAlign)
		if end > maxEnd {
			maxEnd = end
		}
	}
	if maxEnd == 0 {
		maxEnd = GetSizeOfHeaders(buf)
	}
	return maxEnd
}

// ------------------------------------------------------------------ data directories

// GetDirectoryEntry returns a copy of the requested data directory entry, or nil.
func GetDirectoryEntry(buf []byte, dirIndex int) *DataDirectory {
	if dirIndex < 0 || dirIndex >= NumDirs {
		return nil
	}
	if Is64Bit(buf) {
		oh := GetOptionalHeader64(buf)
		if oh == nil {
			return nil
		}
		dd := oh.DataDirectory[dirIndex]
		return &dd
	}
	oh := GetOptionalHeader32(buf)
	if oh == nil {
		return nil
	}
	dd := oh.DataDirectory[dirIndex]
	return &dd
}

// GetExportDirectory returns a copy of IMAGE_EXPORT_DIRECTORY, or nil.
func GetExportDirectory(buf []byte) *ExportDirectory {
	dd := GetDirectoryEntry(buf, DirExport)
	if dd == nil || dd.VirtualAddress == 0 {
		return nil
	}
	off := int(dd.VirtualAddress)
	if !ValidatePtrBytes(buf, off, 40) { // sizeof IMAGE_EXPORT_DIRECTORY
		return nil
	}
	var ed ExportDirectory
	if err := binary.Read(bytes.NewReader(buf[off:]), le, &ed); err != nil {
		return nil
	}
	return &ed
}

// ------------------------------------------------------------------ update helpers

// UpdateImageBase writes a new ImageBase value into buf in place.
// Returns false if the buffer is too small.
func UpdateImageBase(buf []byte, newBase uint64) bool {
	if Is64Bit(buf) {
		oh := GetOptionalHeader64(buf)
		if oh == nil {
			return false
		}
		off := getOptOff(buf)
		if off < 0 {
			return false
		}
		// ImageBase is at offset 24 within OptionalHeader64
		le.PutUint64(buf[off+24:], newBase)
		return true
	}
	oh := GetOptionalHeader32(buf)
	if oh == nil {
		return false
	}
	off := getOptOff(buf)
	if off < 0 {
		return false
	}
	// ImageBase is at offset 28 within OptionalHeader32
	le.PutUint32(buf[off+28:], uint32(newBase))
	return true
}

// UpdateImageSize writes a new SizeOfImage into buf in place.
func UpdateImageSize(buf []byte, newSize uint32) bool {
	off := getOptOff(buf)
	if off < 0 {
		return false
	}
	var sizeOff int
	if Is64Bit(buf) {
		sizeOff = off + 56 // SizeOfImage at offset 56 in PE32+
	} else {
		sizeOff = off + 56 // SizeOfImage at offset 56 in PE32 too
	}
	if sizeOff+4 > len(buf) {
		return false
	}
	le.PutUint32(buf[sizeOff:], newSize)
	return true
}

// UpdateEntryPointRVA writes a new AddressOfEntryPoint into buf in place.
func UpdateEntryPointRVA(buf []byte, rva uint32) bool {
	off := getOptOff(buf)
	if off < 0 {
		return false
	}
	// AddressOfEntryPoint is at offset 16 in both PE32 and PE32+
	epOff := off + 16
	if epOff+4 > len(buf) {
		return false
	}
	le.PutUint32(buf[epOff:], rva)
	return true
}

// ------------------------------------------------------------------ misc

// IsDotNet returns true when the PE has a non-zero COMRuntime data directory
// (i.e. is a .NET assembly).
func IsDotNet(buf []byte) bool {
	dd := GetDirectoryEntry(buf, DirCOMRuntime)
	return dd != nil && dd.VirtualAddress != 0
}

// HasRelocations returns true when the PE has a non-empty base-relocation
// directory.
func HasRelocations(buf []byte) bool {
	dd := GetDirectoryEntry(buf, DirBaseReloc)
	return dd != nil && dd.VirtualAddress != 0 && dd.Size != 0
}

// SetSectionAlignment writes the given alignment into the optional header.
// isFile = true sets FileAlignment; false sets SectionAlignment.
func SetSectionAlignment(buf []byte, isFile bool, align uint32) bool {
	off := getOptOff(buf)
	if off < 0 {
		return false
	}
	var fieldOff int
	if Is64Bit(buf) {
		// SectionAlignment @ 32, FileAlignment @ 36
		if isFile {
			fieldOff = off + 36
		} else {
			fieldOff = off + 32
		}
	} else {
		if isFile {
			fieldOff = off + 36
		} else {
			fieldOff = off + 32
		}
	}
	if fieldOff+4 > len(buf) {
		return false
	}
	le.PutUint32(buf[fieldOff:], align)
	return true
}
