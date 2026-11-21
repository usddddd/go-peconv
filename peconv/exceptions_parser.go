package peconv

// exceptions_parser.go — exception directory (.pdata) parsing
// Port of exceptions_parser.cpp / exceptions_parser.h

// ListRuntimeFunctions returns all RUNTIME_FUNCTION entries from the exception
// directory (.pdata).  The slice is a copy.
func ListRuntimeFunctions(buf []byte) []RuntimeFunctionEntry {
	dd := GetDirectoryEntry(buf, DirException)
	if dd == nil || dd.VirtualAddress == 0 || dd.Size == 0 {
		return nil
	}
	off := int(dd.VirtualAddress)
	count := int(dd.Size) / 12 // sizeof RUNTIME_FUNCTION_ENTRY = 12
	out := make([]RuntimeFunctionEntry, 0, count)
	for i := 0; i < count; i++ {
		entOff := off + i*12
		if !ValidatePtrBytes(buf, entOff, 12) {
			break
		}
		var rf RuntimeFunctionEntry
		rf.BeginAddress = le.Uint32(buf[entOff:])
		rf.EndAddress = le.Uint32(buf[entOff+4:])
		rf.UnwindInfoAddress = le.Uint32(buf[entOff+8:])
		if rf.BeginAddress == 0 && rf.EndAddress == 0 {
			break // null terminator
		}
		out = append(out, rf)
	}
	return out
}

// FindRuntimeFunctionForRVA returns the RUNTIME_FUNCTION entry that covers rva,
// or nil if none is found.
func FindRuntimeFunctionForRVA(buf []byte, rva uint32) *RuntimeFunctionEntry {
	entries := ListRuntimeFunctions(buf)
	for i := range entries {
		if rva >= entries[i].BeginAddress && rva < entries[i].EndAddress {
			return &entries[i]
		}
	}
	return nil
}
