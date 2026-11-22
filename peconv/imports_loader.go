package peconv

import "encoding/binary"

// imports_loader.go — import table parsing and filling
// Port of imports_loader.cpp / imports_loader.h

// FunctionResolver is the callback used to fill import thunks.
// libName is the DLL name (e.g. "kernel32.dll"), funcName is the
// exported name or "" for ordinal imports.  ordinal is 0 for name imports.
// Returns the resolved function address, or 0 if unresolved.
type FunctionResolver func(libName, funcName string, ordinal uint16) uint64

// ImportThunkCallback is called once per import thunk.
// libName is the importing DLL name.
// thunkRVA is the RVA of the IAT slot.
// funcName / ordinal identify the imported function.
type ImportThunkCallback func(libName, funcName string, ordinal uint16, thunkRVA uint32)

// ImportDescriptors returns every ImportDescriptor from the import directory.
func ImportDescriptors(buf []byte) []ImportDescriptor {
	dd := GetDirectoryEntry(buf, DirImport)
	if dd == nil || dd.VirtualAddress == 0 {
		return nil
	}
	off := int(dd.VirtualAddress)
	var out []ImportDescriptor
	for {
		if !ValidatePtrBytes(buf, off, 20) {
			break
		}
		var id ImportDescriptor
		id.OriginalFirstThunk = le.Uint32(buf[off:])
		id.TimeDateStamp = le.Uint32(buf[off+4:])
		id.ForwarderChain = le.Uint32(buf[off+8:])
		id.Name = le.Uint32(buf[off+12:])
		id.FirstThunk = le.Uint32(buf[off+16:])
		off += 20
		// null terminator descriptor
		if id.OriginalFirstThunk == 0 && id.Name == 0 && id.FirstThunk == 0 {
			break
		}
		out = append(out, id)
	}
	return out
}

// WalkImportThunks iterates import thunks for buf, calling cb for each entry.
// is64 controls whether thunk entries are 8 or 4 bytes wide.
func WalkImportThunks(buf []byte, cb ImportThunkCallback) {
	is64 := Is64Bit(buf)
	descs := ImportDescriptors(buf)
	for _, id := range descs {
		libNameOff := int(id.Name)
		libName, ok := ReadCString(buf, libNameOff)
		if !ok {
			continue
		}

		// Use OriginalFirstThunk if non-zero, else FirstThunk (bound imports)
		thunkRVA := id.OriginalFirstThunk
		if thunkRVA == 0 {
			thunkRVA = id.FirstThunk
		}
		iatRVA := id.FirstThunk

		thunkOff := int(thunkRVA)
		iatOff := int(iatRVA)

		step := 4
		if is64 {
			step = 8
		}

		for {
			if !ValidatePtrBytes(buf, thunkOff, step) || !ValidatePtrBytes(buf, iatOff, step) {
				break
			}
			var thunkVal, iatVal uint64
			if is64 {
				thunkVal = le.Uint64(buf[thunkOff:])
				iatVal = le.Uint64(buf[iatOff:])
			} else {
				thunkVal = uint64(le.Uint32(buf[thunkOff:]))
				iatVal = uint64(le.Uint32(buf[iatOff:]))
			}
			_ = iatVal

			if thunkVal == 0 {
				break
			}

			var funcName string
			var ordinal uint16
			if is64 {
				if thunkVal&OrdinalFlag64 != 0 {
					ordinal = uint16(thunkVal & 0xFFFF)
				} else {
					nameOff := int(thunkVal & 0x7FFFFFFFFFFFFFFF)
					if ValidatePtrBytes(buf, nameOff+2, 1) {
						funcName, _ = ReadCString(buf, nameOff+2)
						ordinal = uint16(le.Uint16(buf[nameOff:]))
					}
				}
			} else {
				if thunkVal&OrdinalFlag32 != 0 {
					ordinal = uint16(thunkVal & 0xFFFF)
				} else {
					nameOff := int(thunkVal & 0x7FFFFFFF)
					if ValidatePtrBytes(buf, nameOff+2, 1) {
						funcName, _ = ReadCString(buf, nameOff+2)
						ordinal = uint16(le.Uint16(buf[nameOff:]))
					}
				}
			}

			iatThunkRVA := uint32(iatOff)
			cb(libName, funcName, ordinal, iatThunkRVA)

			thunkOff += step
			iatOff += step
		}
	}
}

// FillImports walks the import table of buf and fills each IAT slot using
// resolver.  Returns false if any mandatory import cannot be resolved.
// resolver returning 0 for an entry is treated as a failure.
func FillImports(buf []byte, resolver FunctionResolver) bool {
	is64 := Is64Bit(buf)
	descs := ImportDescriptors(buf)
	allOk := true

	for _, id := range descs {
		libNameOff := int(id.Name)
		libName, ok := ReadCString(buf, libNameOff)
		if !ok {
			allOk = false
			continue
		}

		thunkRVA := id.OriginalFirstThunk
		if thunkRVA == 0 {
			thunkRVA = id.FirstThunk
		}
		iatRVA := id.FirstThunk

		thunkOff := int(thunkRVA)
		iatOff := int(iatRVA)
		step := 4
		if is64 {
			step = 8
		}

		for {
			if !ValidatePtrBytes(buf, thunkOff, step) || !ValidatePtrBytes(buf, iatOff, step) {
				break
			}
			var thunkVal uint64
			if is64 {
				thunkVal = le.Uint64(buf[thunkOff:])
			} else {
				thunkVal = uint64(le.Uint32(buf[thunkOff:]))
			}
			if thunkVal == 0 {
				break
			}

			var funcName string
			var ordinal uint16
			if is64 {
				if thunkVal&OrdinalFlag64 != 0 {
					ordinal = uint16(thunkVal & 0xFFFF)
				} else {
					nameOff := int(thunkVal & 0x7FFFFFFFFFFFFFFF)
					if ValidatePtrBytes(buf, nameOff+2, 1) {
						funcName, _ = ReadCString(buf, nameOff+2)
					}
				}
			} else {
				if thunkVal&OrdinalFlag32 != 0 {
					ordinal = uint16(thunkVal & 0xFFFF)
				} else {
					nameOff := int(thunkVal & 0x7FFFFFFF)
					if ValidatePtrBytes(buf, nameOff+2, 1) {
						funcName, _ = ReadCString(buf, nameOff+2)
					}
				}
			}

			addr := resolver(libName, funcName, ordinal)
			if addr == 0 {
				// When resolution fails, zero the IAT slot instead of leaving
				// the raw ILT value (which has IMAGE_ORDINAL_FLAG64 set)
				binary.LittleEndian.PutUint64(buf[iatOff:], 0)
				allOk = false
			} else {
				if is64 {
					if iatOff+8 <= len(buf) {
						le.PutUint64(buf[iatOff:], addr)
					}
				} else {
					if iatOff+4 <= len(buf) {
						le.PutUint32(buf[iatOff:], uint32(addr))
					}
				}
			}

			thunkOff += step
			iatOff += step
		}
	}
	return allOk
}

// CollectImportThunks returns a set of RVAs of IAT slots (used by hooking logic).
func CollectImportThunks(buf []byte) map[uint32]struct{} {
	out := make(map[uint32]struct{})
	WalkImportThunks(buf, func(_, _ string, _ uint16, thunkRVA uint32) {
		out[thunkRVA] = struct{}{}
	})
	return out
}
