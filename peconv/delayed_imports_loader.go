package peconv

// delayed_imports_loader.go — delay-load import directory parsing
// Port of delayed_imports_loader.cpp / delayed_imports_loader.h

// DelayImportDescriptor mirrors the ImgDelayDescr structure.
type DelayImportDescriptor struct {
	Attributes    uint32 // 0 = uses virtual addresses, 1 = uses RVAs
	DLLName       uint32 // RVA or VA of DLL name string
	ModuleHandle  uint32 // RVA of module handle (HMODULE*)
	IAT           uint32 // RVA of import address table
	NameTable     uint32 // RVA of name table (same layout as regular ImportDescriptor)
	BoundIAT      uint32 // RVA of bound IAT (optional)
	UnloadIAT     uint32 // RVA of unload information table (optional)
	TimeDateStamp uint32
}

// DelayImportDescriptors returns all delay-load descriptors from buf.
func DelayImportDescriptors(buf []byte) []DelayImportDescriptor {
	dd := GetDirectoryEntry(buf, DirDelayImport)
	if dd == nil || dd.VirtualAddress == 0 {
		return nil
	}
	off := int(dd.VirtualAddress)
	var out []DelayImportDescriptor
	for {
		if !ValidatePtrBytes(buf, off, 32) {
			break
		}
		var d DelayImportDescriptor
		d.Attributes = le.Uint32(buf[off:])
		d.DLLName = le.Uint32(buf[off+4:])
		d.ModuleHandle = le.Uint32(buf[off+8:])
		d.IAT = le.Uint32(buf[off+12:])
		d.NameTable = le.Uint32(buf[off+16:])
		d.BoundIAT = le.Uint32(buf[off+20:])
		d.UnloadIAT = le.Uint32(buf[off+24:])
		d.TimeDateStamp = le.Uint32(buf[off+28:])
		off += 32
		if d.DLLName == 0 && d.IAT == 0 {
			break
		}
		out = append(out, d)
	}
	return out
}

// WalkDelayImportThunks iterates delay-load import thunks, calling cb for each.
func WalkDelayImportThunks(buf []byte, cb ImportThunkCallback) {
	is64 := Is64Bit(buf)
	descs := DelayImportDescriptors(buf)
	for _, d := range descs {
		dllNameOff := int(d.DLLName)
		libName, ok := ReadCString(buf, dllNameOff)
		if !ok {
			continue
		}
		nameOff := int(d.NameTable)
		iatOff := int(d.IAT)
		step := 4
		if is64 {
			step = 8
		}
		for {
			if !ValidatePtrBytes(buf, nameOff, step) || !ValidatePtrBytes(buf, iatOff, step) {
				break
			}
			var nameVal uint64
			if is64 {
				nameVal = le.Uint64(buf[nameOff:])
			} else {
				nameVal = uint64(le.Uint32(buf[nameOff:]))
			}
			if nameVal == 0 {
				break
			}
			var funcName string
			var ordinal uint16
			if is64 {
				if nameVal&OrdinalFlag64 != 0 {
					ordinal = uint16(nameVal & 0xFFFF)
				} else {
					hn := int(nameVal & 0x7FFFFFFFFFFFFFFF)
					if ValidatePtrBytes(buf, hn+2, 1) {
						funcName, _ = ReadCString(buf, hn+2)
						ordinal = uint16(le.Uint16(buf[hn:]))
					}
				}
			} else {
				if nameVal&OrdinalFlag32 != 0 {
					ordinal = uint16(nameVal & 0xFFFF)
				} else {
					hn := int(nameVal & 0x7FFFFFFF)
					if ValidatePtrBytes(buf, hn+2, 1) {
						funcName, _ = ReadCString(buf, hn+2)
						ordinal = uint16(le.Uint16(buf[hn:]))
					}
				}
			}
			cb(libName, funcName, ordinal, uint32(iatOff))
			nameOff += step
			iatOff += step
		}
	}
}

// FillDelayImports fills delay-load IAT slots using resolver.
func FillDelayImports(buf []byte, resolver FunctionResolver) bool {
	is64 := Is64Bit(buf)
	descs := DelayImportDescriptors(buf)
	allOk := true
	for _, d := range descs {
		dllNameOff := int(d.DLLName)
		libName, ok := ReadCString(buf, dllNameOff)
		if !ok {
			allOk = false
			continue
		}
		nameOff := int(d.NameTable)
		iatOff := int(d.IAT)
		step := 4
		if is64 {
			step = 8
		}
		for {
			if !ValidatePtrBytes(buf, nameOff, step) || !ValidatePtrBytes(buf, iatOff, step) {
				break
			}
			var nameVal uint64
			if is64 {
				nameVal = le.Uint64(buf[nameOff:])
			} else {
				nameVal = uint64(le.Uint32(buf[nameOff:]))
			}
			if nameVal == 0 {
				break
			}
			var funcName string
			var ordinal uint16
			if is64 {
				if nameVal&OrdinalFlag64 != 0 {
					ordinal = uint16(nameVal & 0xFFFF)
				} else {
					hn := int(nameVal & 0x7FFFFFFFFFFFFFFF)
					if ValidatePtrBytes(buf, hn+2, 1) {
						funcName, _ = ReadCString(buf, hn+2)
					}
				}
			} else {
				if nameVal&OrdinalFlag32 != 0 {
					ordinal = uint16(nameVal & 0xFFFF)
				} else {
					hn := int(nameVal & 0x7FFFFFFF)
					if ValidatePtrBytes(buf, hn+2, 1) {
						funcName, _ = ReadCString(buf, hn+2)
					}
				}
			}
			addr := resolver(libName, funcName, ordinal)
			if addr == 0 {
				allOk = false
			} else {
				if is64 && iatOff+8 <= len(buf) {
					le.PutUint64(buf[iatOff:], addr)
				} else if iatOff+4 <= len(buf) {
					le.PutUint32(buf[iatOff:], uint32(addr))
				}
			}
			nameOff += step
			iatOff += step
		}
	}
	return allOk
}
