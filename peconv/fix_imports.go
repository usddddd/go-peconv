package peconv

// fix_imports.go — import fixing utilities
// Port of fix_imports.cpp / fix_imports.h

// CollectImports returns a map from IAT RVA → ExportedFunc for every import
// thunk in buf.  Useful for reconstructing an import table from a dump.
func CollectImports(buf []byte) map[uint32]*ExportedFunc {
	out := make(map[uint32]*ExportedFunc)
	WalkImportThunks(buf, func(libName, funcName string, ordinal uint16, thunkRVA uint32) {
		short := GetDLLShortname(libName)
		f := &ExportedFunc{DLL: short, Name: funcName, Ordinal: ordinal}
		out[thunkRVA] = f
	})
	return out
}

// FindImportByAddr scans a virtually-mapped buf for an IAT slot whose filled
// value matches addr.  Returns the matching ExportedFunc or nil.
func FindImportByAddr(buf []byte, addr uint64) *ExportedFunc {
	is64 := Is64Bit(buf)
	step := 4
	if is64 {
		step = 8
	}

	var found *ExportedFunc
	WalkImportThunks(buf, func(libName, funcName string, ordinal uint16, thunkRVA uint32) {
		if found != nil {
			return
		}
		off := int(thunkRVA)
		if !ValidatePtrBytes(buf, off, step) {
			return
		}
		var val uint64
		if is64 {
			val = le.Uint64(buf[off:])
		} else {
			val = uint64(le.Uint32(buf[off:]))
		}
		if val == addr {
			short := GetDLLShortname(libName)
			found = &ExportedFunc{DLL: short, Name: funcName, Ordinal: ordinal}
		}
	})
	return found
}
