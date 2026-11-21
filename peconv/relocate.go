package peconv

// relocate.go — base-relocation processing (port of relocate.cpp / relocate.h)
//
// RelocBlockCallback is the visitor interface; ApplyRelocations is the
// high-level helper.

import "encoding/binary"

// RelocBlockCallback is called once per relocation field.
// relocFieldOff is the byte offset within modulePtr of the field to patch.
// Return false to abort the entire relocation pass.
type RelocBlockCallback func(buf []byte, relocFieldOff int) bool

// ProcessRelocationTable iterates every relocation block and calls cb for each
// non-zero entry.  Pass nil for cb to validate the table without patching.
func ProcessRelocationTable(buf []byte, cb RelocBlockCallback) bool {
	dd := GetDirectoryEntry(buf, DirBaseReloc)
	if dd == nil || dd.VirtualAddress == 0 {
		return false
	}
	maxSize := int(dd.Size)
	relocAddr := int(dd.VirtualAddress)
	is64 := Is64Bit(buf)

	parsedSize := 0
	for parsedSize < maxSize {
		blockOff := relocAddr + parsedSize
		if !ValidatePtrBytes(buf, blockOff, 8) { // sizeof IMAGE_BASE_RELOCATION
			return false
		}
		pageVA := le.Uint32(buf[blockOff:])
		blockSize := int(le.Uint32(buf[blockOff+4:]))
		if blockSize < 8 {
			return false
		}
		entriesNum := (blockSize - 8) / 2
		entryStart := blockOff + 8
		if !ValidatePtrBytes(buf, entryStart, entriesNum*2) {
			return false
		}
		for i := 0; i < entriesNum; i++ {
			word := le.Uint16(buf[entryStart+i*2:])
			typ := word >> 12
			offset := uint32(word & 0x0FFF)
			if typ == RelocAbsolute {
				continue
			}
			if typ != Reloc32Bit && typ != Reloc64Bit {
				if cb != nil {
					return false
				}
				continue
			}
			fieldOff := int(pageVA) + int(offset)
			fieldSize := 4
			if is64 {
				fieldSize = 8
			}
			if !ValidatePtrBytes(buf, fieldOff, fieldSize) {
				if cb != nil {
					return false
				}
				continue
			}
			if cb != nil {
				if !cb(buf, fieldOff) {
					return false
				}
			}
		}
		newParsed := parsedSize + blockSize
		if newParsed < parsedSize { // overflow guard
			return false
		}
		parsedSize = newParsed
	}
	return true
}

// RelocateModule applies base relocations to buf so that the image appears to
// be loaded at newBase.  oldBase is the original ImageBase (pass 0 to read
// it from the headers).
func RelocateModule(buf []byte, newBase, oldBase uint64) bool {
	if len(buf) == 0 {
		return false
	}
	if oldBase == 0 {
		oldBase = GetImageBase(buf)
	}
	if newBase == oldBase {
		return true
	}
	is64 := Is64Bit(buf)
	cb := func(b []byte, off int) bool {
		if is64 {
			v := binary.LittleEndian.Uint64(b[off:])
			rva := v - oldBase
			binary.LittleEndian.PutUint64(b[off:], rva+newBase)
		} else {
			v := uint64(binary.LittleEndian.Uint32(b[off:]))
			rva := v - oldBase
			binary.LittleEndian.PutUint32(b[off:], uint32(rva+newBase))
		}
		return true
	}
	if !ProcessRelocationTable(buf, cb) {
		return false
	}
	return true
}

// HasValidRelocationTable returns true if the relocation table parses
// without errors (but does not apply any changes).
func HasValidRelocationTable(buf []byte) bool {
	return ProcessRelocationTable(buf, nil)
}

// CollectRelocValues collects all VA values that appear at relocation fields
// into a set (map[uint64]struct{}).  Useful for distinguishing VA from RVA
// in TLS / exception directories.
func CollectRelocValues(buf []byte) map[uint64]struct{} {
	out := make(map[uint64]struct{})
	is64 := Is64Bit(buf)
	ProcessRelocationTable(buf, func(b []byte, off int) bool {
		var v uint64
		if is64 {
			v = binary.LittleEndian.Uint64(b[off:])
		} else {
			v = uint64(binary.LittleEndian.Uint32(b[off:]))
		}
		out[v] = struct{}{}
		return true
	})
	return out
}

// VirtualAddrToRVA converts a potential VA or RVA into an RVA.
// relocValues may be nil (or empty) to use a simple heuristic.
func VirtualAddrToRVA(buf []byte, addr uint64, relocValues map[uint64]struct{}) (uint32, bool) {
	if addr == 0 {
		return 0, false
	}
	modSize := uint64(len(buf))
	imgBase := GetImageBase(buf)

	if len(relocValues) == 0 {
		// no relocation table: simple heuristic
		if addr >= imgBase && addr < imgBase+modSize {
			return uint32(addr - imgBase), true
		}
		if addr < modSize {
			return uint32(addr), true
		}
		return 0, false
	}
	if _, isVA := relocValues[addr]; isVA {
		if addr < imgBase {
			return 0, false
		}
		return uint32(addr - imgBase), true
	}
	// treat as RVA
	if addr > modSize {
		return 0, false
	}
	return uint32(addr), true
}
