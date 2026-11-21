package peconv

import (
	"encoding/binary"
	"testing"
)

// buildMZ builds a minimal valid PE32 or PE32+ image in raw format.
func buildMZ(is64 bool) []byte {
	buf := make([]byte, 0x1000)
	le := binary.LittleEndian

	// DOS header
	le.PutUint16(buf[0:], MZMagic)
	le.PutUint32(buf[0x3C:], 0x40) // e_lfanew = 0x40

	// PE signature
	le.PutUint32(buf[0x40:], PEMagic)

	// File header
	le.PutUint16(buf[0x44:], 2)   // NumberOfSections
	var optSize uint16
	if is64 {
		optSize = 240
		le.PutUint16(buf[0x44+2*3:], optSize)
	} else {
		optSize = 224
		le.PutUint16(buf[0x44+2*3:], optSize)
	}

	// Optional header
	optOff := 0x40 + 4 + 20
	if is64 {
		le.PutUint16(buf[optOff:], OPT64Magic)
		le.PutUint32(buf[optOff+56:], 0x3000) // SizeOfImage
		le.PutUint64(buf[optOff+24:], 0x140000000)
		le.PutUint32(buf[optOff+16:], 0x1000) // AddressOfEntryPoint
		le.PutUint32(buf[optOff+60:], 0x400)  // SizeOfHeaders
	} else {
		le.PutUint16(buf[optOff:], OPT32Magic)
		le.PutUint32(buf[optOff+56:], 0x3000) // SizeOfImage
		le.PutUint32(buf[optOff+28:], 0x400000)
		le.PutUint32(buf[optOff+16:], 0x1000) // AddressOfEntryPoint
		le.PutUint32(buf[optOff+60:], 0x400)  // SizeOfHeaders
	}
	return buf
}

func TestGetNTHdrsOffset(t *testing.T) {
	buf := buildMZ(false)
	off := GetNTHdrsOffset(buf)
	if off != 0x40 {
		t.Fatalf("expected 0x40 got %d", off)
	}
	// corrupt MZ magic
	bad := make([]byte, len(buf))
	copy(bad, buf)
	bad[0] = 0
	if GetNTHdrsOffset(bad) != -1 {
		t.Fatal("expected -1 for bad MZ")
	}
}

func TestIs64Bit(t *testing.T) {
	if Is64Bit(buildMZ(false)) {
		t.Fatal("32-bit PE reported as 64-bit")
	}
	if !Is64Bit(buildMZ(true)) {
		t.Fatal("64-bit PE reported as 32-bit")
	}
}

func TestGetImageSize(t *testing.T) {
	size := GetImageSize(buildMZ(false))
	if size != 0x3000 {
		t.Fatalf("expected 0x3000 got 0x%x", size)
	}
	size = GetImageSize(buildMZ(true))
	if size != 0x3000 {
		t.Fatalf("expected 0x3000 got 0x%x", size)
	}
}

func TestGetImageBase(t *testing.T) {
	if GetImageBase(buildMZ(false)) != 0x400000 {
		t.Fatal("wrong 32-bit image base")
	}
	if GetImageBase(buildMZ(true)) != 0x140000000 {
		t.Fatal("wrong 64-bit image base")
	}
}

func TestGetEntryPointRVA(t *testing.T) {
	if GetEntryPointRVA(buildMZ(false)) != 0x1000 {
		t.Fatal("wrong EP RVA")
	}
}

func TestUpdateImageBase(t *testing.T) {
	buf := buildMZ(false)
	if !UpdateImageBase(buf, 0x500000) {
		t.Fatal("UpdateImageBase returned false")
	}
	if GetImageBase(buf) != 0x500000 {
		t.Fatal("base not updated")
	}
}

func TestRoundUpToUnit(t *testing.T) {
	cases := [][3]uint32{
		{0, 0x1000, 0},
		{1, 0x1000, 0x1000},
		{0x1000, 0x1000, 0x1000},
		{0x1001, 0x1000, 0x2000},
		{0x200, 0x200, 0x200},
	}
	for _, c := range cases {
		got := RoundUpToUnit(c[0], c[1])
		if got != c[2] {
			t.Errorf("RoundUpToUnit(%x,%x) = %x want %x", c[0], c[1], got, c[2])
		}
	}
}

func TestValidatePtr(t *testing.T) {
	if !ValidatePtr(100, 0, 100) {
		t.Fatal("0+100 should fit in 100")
	}
	if ValidatePtr(100, 0, 101) {
		t.Fatal("0+101 should not fit in 100")
	}
	if ValidatePtr(100, 50, 51) {
		t.Fatal("50+51 should not fit in 100")
	}
	if !ValidatePtr(100, 50, 50) {
		t.Fatal("50+50 should fit in 100")
	}
}

func TestReadCString(t *testing.T) {
	buf := []byte{'h', 'e', 'l', 'l', 'o', 0, 'x'}
	s, ok := ReadCString(buf, 0)
	if !ok || s != "hello" {
		t.Fatalf("got %q %v", s, ok)
	}
	_, ok = ReadCString(buf, 10)
	if ok {
		t.Fatal("out of range should return false")
	}
}

func TestPeRawToVirtual(t *testing.T) {
	// Build a minimal PE with one section
	raw := make([]byte, 0x600)
	le := binary.LittleEndian

	le.PutUint16(raw[0:], MZMagic)
	le.PutUint32(raw[0x3C:], 0x40)
	le.PutUint32(raw[0x40:], PEMagic)

	// File header (starts at 0x44)
	// FileHeader layout: Machine(2) Sections(2) TimeDateStamp(4) SymbolTable(4)
	//                    NumberOfSymbols(4) SizeOfOptionalHeader(2) Characteristics(2)
	// SizeOfOptionalHeader is at offset 16 within FileHeader = 0x44+16 = 0x54
	le.PutUint16(raw[0x44:], 1)    // Machine = 1 (keep non-zero so it parses)
	le.PutUint16(raw[0x44+2:], 1)  // NumberOfSections
	le.PutUint16(raw[0x44+16:], 224) // SizeOfOptionalHeader

	// Optional header starts at ntOff+4+20 = 0x40+4+20 = 0x58
	optOff := 0x40 + 4 + 20 // = 0x58
	le.PutUint16(raw[optOff:], OPT32Magic)
	le.PutUint32(raw[optOff+56:], 0x2000)   // SizeOfImage
	le.PutUint32(raw[optOff+28:], 0x400000) // ImageBase
	le.PutUint32(raw[optOff+16:], 0x1000)   // AddressOfEntryPoint
	le.PutUint32(raw[optOff+60:], 0x400)    // SizeOfHeaders
	le.PutUint32(raw[optOff+32:], 0x1000)   // SectionAlignment
	le.PutUint32(raw[optOff+36:], 0x200)    // FileAlignment

	// Section header starts at ntOff+4+20+SizeOfOptionalHeader = 0x40+4+20+224 = 0x134
	// SectionHeader layout: Name[8] VirtualSize[4] VirtualAddress[4] SizeOfRawData[4]
	//                        PointerToRawData[4] ... Characteristics[4]
	secOff := 0x40 + 4 + 20 + 224 // = 0x134
	copy(raw[secOff:], ".text\x00\x00\x00")
	le.PutUint32(raw[secOff+8:], 0)       // VirtualSize (0 → use SizeOfRawData)
	le.PutUint32(raw[secOff+12:], 0x1000) // VirtualAddress
	le.PutUint32(raw[secOff+16:], 0x200)  // SizeOfRawData
	le.PutUint32(raw[secOff+20:], 0x400)  // PointerToRawData
	le.PutUint32(raw[secOff+36:], ScnCntCode|ScnMemExecute|ScnMemRead)

	// Section data at PointerToRawData=0x400
	raw[0x400] = 0x90 // NOP

	mapped, size := PeRawToVirtual(raw)
	if mapped == nil {
		t.Fatal("PeRawToVirtual returned nil")
	}
	if size != 0x2000 {
		t.Fatalf("expected 0x2000 got 0x%x", size)
	}
	// NOP should be at virtual offset 0x1000
	if mapped[0x1000] != 0x90 {
		t.Fatalf("NOP not found at VA 0x1000, got 0x%x", mapped[0x1000])
	}
}

func TestRelocateModule(t *testing.T) {
	// Build a 32-bit PE with a relocation entry pointing to offset 0x1004
	buf := make([]byte, 0x2000)
	le := binary.LittleEndian

	le.PutUint16(buf[0:], MZMagic)
	le.PutUint32(buf[0x3C:], 0x40)
	le.PutUint32(buf[0x40:], PEMagic)
	// FileHeader at 0x44: Machine(2) NumberOfSections(2) ... SizeOfOptionalHeader at +16
	le.PutUint16(buf[0x44:], 1)      // Machine
	le.PutUint16(buf[0x44+2:], 1)    // NumberOfSections
	le.PutUint16(buf[0x44+16:], 224) // SizeOfOptionalHeader

	// Optional header at ntOff+4+20 = 0x40+4+20 = 0x58
	optOff := 0x40 + 4 + 20 // = 0x58
	le.PutUint16(buf[optOff:], OPT32Magic)
	le.PutUint32(buf[optOff+56:], uint32(len(buf))) // SizeOfImage
	le.PutUint32(buf[optOff+28:], 0x400000)         // ImageBase
	le.PutUint32(buf[optOff+60:], 0x400)            // SizeOfHeaders
	le.PutUint32(buf[optOff+32:], 0x1000)           // SectionAlignment
	le.PutUint32(buf[optOff+36:], 0x200)            // FileAlignment
	// DataDirectory[DirBaseReloc=5] starts at optOff+96+5*8 = optOff+136
	le.PutUint32(buf[optOff+136:], 0x1200) // DataDirectory[DirBaseReloc].VirtualAddress
	le.PutUint32(buf[optOff+140:], 12)     // DataDirectory[DirBaseReloc].Size

	// Place a VA value at offset 0x1004 (= ImageBase + 0x4)
	le.PutUint32(buf[0x1004:], 0x400000+0x4)

	// Relocation block at RVA 0x1200:
	// VirtualAddress=0x1000, SizeOfBlock=12
	le.PutUint32(buf[0x1200:], 0x1000) // page VA
	le.PutUint32(buf[0x1204:], 12)     // block size = 8 header + 2 entry + 2 padding
	// entry: type=3 (Reloc32Bit), offset=4
	le.PutUint16(buf[0x1208:], (Reloc32Bit<<12)|4)
	le.PutUint16(buf[0x120A:], 0) // padding

	newBase := uint64(0x500000)
	if !RelocateModule(buf, newBase, 0) {
		t.Fatal("RelocateModule failed")
	}
	got := le.Uint32(buf[0x1004:])
	want := uint32(0x500000 + 0x4)
	if got != want {
		t.Fatalf("relocation result 0x%x != 0x%x", got, want)
	}
}
