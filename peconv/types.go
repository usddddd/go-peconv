// Package peconv provides PE (Portable Executable) parsing, mapping, and
// manipulation utilities — a Go port of hasherezade's libpeconv C++ library.
//
// All functions operate on raw []byte slices representing PE images in either
// raw (on-disk) or virtual (in-memory mapped) format. No CGo, no syscall
// allocations are required for the pure parsing layer; the Windows allocation
// helpers (AllocPeBuffer / FreePeBuffer) use syscall and are only relevant
// when running on Windows.
package peconv

import "encoding/binary"

// little-endian byte order used throughout the PE format.
var le = binary.LittleEndian

// ------------------------------------------------------------------ constants

const (
	// Magic values
	MZMagic   = 0x5A4D // "MZ"
	PEMagic   = 0x00004550
	OPT32Magic = 0x010B
	OPT64Magic = 0x020B

	// Data directory indices
	DirExport      = 0
	DirImport      = 1
	DirResource    = 2
	DirException   = 3
	DirSecurity    = 4
	DirBaseReloc   = 5
	DirDebug       = 6
	DirArchitecture= 7
	DirGlobalPtr   = 8
	DirTLS         = 9
	DirLoadConfig  = 10
	DirBoundImport = 11
	DirIAT         = 12
	DirDelayImport = 13
	DirCOMRuntime  = 14
	NumDirs        = 16

	// Section characteristics
	ScnCntCode               = 0x00000020
	ScnCntInitializedData    = 0x00000040
	ScnCntUninitializedData  = 0x00000080
	ScnMemExecute            = 0x20000000
	ScnMemRead               = 0x40000000
	ScnMemWrite              = 0x80000000

	// Relocation types
	RelocAbsolute = 0
	Reloc32Bit    = 3
	Reloc64Bit    = 10

	// Ordinal flags
	OrdinalFlag32 = 0x80000000
	OrdinalFlag64 = 0x8000000000000000

	PageSize = 0x1000

	ImageSizeofSectionHeader = 40
)

// ---------------------------------------------------------------- PE structs
// These mirror the Windows SDK structures.  We read them directly from byte
// slices with encoding/binary so we never need unsafe.Pointer tricks.

// DOSHeader is IMAGE_DOS_HEADER.
type DOSHeader struct {
	Magic    uint16
	_        [29]uint16 // e_cblp … e_res2
	LFANew  uint32    // e_lfanew — offset of PE signature
}

// FileHeader is IMAGE_FILE_HEADER.
type FileHeader struct {
	Machine              uint16
	NumberOfSections     uint16
	TimeDateStamp        uint32
	PointerToSymbolTable uint32
	NumberOfSymbols      uint32
	SizeOfOptionalHeader uint16
	Characteristics      uint16
}

// DataDirectory is IMAGE_DATA_DIRECTORY.
type DataDirectory struct {
	VirtualAddress uint32
	Size           uint32
}

// OptionalHeader32 is IMAGE_OPTIONAL_HEADER32.
type OptionalHeader32 struct {
	Magic                       uint16
	MajorLinkerVersion          uint8
	MinorLinkerVersion          uint8
	SizeOfCode                  uint32
	SizeOfInitializedData       uint32
	SizeOfUninitializedData     uint32
	AddressOfEntryPoint         uint32
	BaseOfCode                  uint32
	BaseOfData                  uint32
	ImageBase                   uint32
	SectionAlignment            uint32
	FileAlignment               uint32
	MajorOperatingSystemVersion uint16
	MinorOperatingSystemVersion uint16
	MajorImageVersion           uint16
	MinorImageVersion           uint16
	MajorSubsystemVersion       uint16
	MinorSubsystemVersion       uint16
	Win32VersionValue           uint32
	SizeOfImage                 uint32
	SizeOfHeaders               uint32
	CheckSum                    uint32
	Subsystem                   uint16
	DllCharacteristics          uint16
	SizeOfStackReserve          uint32
	SizeOfStackCommit           uint32
	SizeOfHeapReserve           uint32
	SizeOfHeapCommit            uint32
	LoaderFlags                 uint32
	NumberOfRvaAndSizes         uint32
	DataDirectory               [NumDirs]DataDirectory
}

// OptionalHeader64 is IMAGE_OPTIONAL_HEADER64.
type OptionalHeader64 struct {
	Magic                       uint16
	MajorLinkerVersion          uint8
	MinorLinkerVersion          uint8
	SizeOfCode                  uint32
	SizeOfInitializedData       uint32
	SizeOfUninitializedData     uint32
	AddressOfEntryPoint         uint32
	BaseOfCode                  uint32
	ImageBase                   uint64
	SectionAlignment            uint32
	FileAlignment               uint32
	MajorOperatingSystemVersion uint16
	MinorOperatingSystemVersion uint16
	MajorImageVersion           uint16
	MinorImageVersion           uint16
	MajorSubsystemVersion       uint16
	MinorSubsystemVersion       uint16
	Win32VersionValue           uint32
	SizeOfImage                 uint32
	SizeOfHeaders               uint32
	CheckSum                    uint32
	Subsystem                   uint16
	DllCharacteristics          uint16
	SizeOfStackReserve          uint64
	SizeOfStackCommit           uint64
	SizeOfHeapReserve           uint64
	SizeOfHeapCommit            uint64
	LoaderFlags                 uint32
	NumberOfRvaAndSizes         uint32
	DataDirectory               [NumDirs]DataDirectory
}

// SectionHeader is IMAGE_SECTION_HEADER.
type SectionHeader struct {
	Name                 [8]byte
	VirtualSize          uint32 // Misc.VirtualSize
	VirtualAddress       uint32
	SizeOfRawData        uint32
	PointerToRawData     uint32
	PointerToRelocations uint32
	PointerToLinenumbers uint32
	NumberOfRelocations  uint16
	NumberOfLinenumbers  uint16
	Characteristics      uint32
}

// ExportDirectory is IMAGE_EXPORT_DIRECTORY.
type ExportDirectory struct {
	Characteristics       uint32
	TimeDateStamp         uint32
	MajorVersion          uint16
	MinorVersion          uint16
	Name                  uint32
	Base                  uint32
	NumberOfFunctions     uint32
	NumberOfNames         uint32
	AddressOfFunctions    uint32
	AddressOfNames        uint32
	AddressOfNameOrdinals uint32
}

// ImportDescriptor is IMAGE_IMPORT_DESCRIPTOR.
type ImportDescriptor struct {
	OriginalFirstThunk uint32 // Characteristics / OriginalFirstThunk
	TimeDateStamp      uint32
	ForwarderChain     uint32
	Name               uint32
	FirstThunk         uint32
}

// BaseRelocation is IMAGE_BASE_RELOCATION.
type BaseRelocation struct {
	VirtualAddress uint32
	SizeOfBlock    uint32
}

// RuntimeFunctionEntry is IMAGE_RUNTIME_FUNCTION_ENTRY (.pdata entry).
type RuntimeFunctionEntry struct {
	BeginAddress      uint32
	EndAddress        uint32
	UnwindInfoAddress uint32
}

// TLSDirectory32 is IMAGE_TLS_DIRECTORY32.
type TLSDirectory32 struct {
	StartAddressOfRawData uint32
	EndAddressOfRawData   uint32
	AddressOfIndex        uint32
	AddressOfCallBacks    uint32
	SizeOfZeroFill        uint32
	Characteristics       uint32
}

// TLSDirectory64 is IMAGE_TLS_DIRECTORY64.
type TLSDirectory64 struct {
	StartAddressOfRawData uint64
	EndAddressOfRawData   uint64
	AddressOfIndex        uint64
	AddressOfCallBacks    uint64
	SizeOfZeroFill        uint32
	Characteristics       uint32
}
