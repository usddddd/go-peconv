package peconv

// exports_lookup.go — export directory search
// Port of exports_lookup.cpp / exports_lookup.h

// ExportedFunc describes one exported function (name + ordinal + DLL).
type ExportedFunc struct {
	DLL     string // short DLL name (no path, no extension)
	Name    string // empty if export-by-ordinal
	Ordinal uint16
}

// GetExportedFunc looks up a function in the export directory of buf by name.
// Returns the byte offset of the function within buf, or -1.
// Name comparison is case-insensitive.
//
// To look up by ordinal, leave name empty and set ordinal != 0.
func GetExportedFunc(buf []byte, name string, ordinal uint16) int {
	modSize := len(buf)
	ed := GetExportDirectory(buf)
	if ed == nil {
		return -1
	}

	funcsRVA := int(ed.AddressOfFunctions)
	namesRVA := int(ed.AddressOfNames)
	ordsRVA := int(ed.AddressOfNameOrdinals)
	nFuncs := int(ed.NumberOfFunctions)
	nNames := int(ed.NumberOfNames)
	ordBase := int(ed.Base)

	byOrdinal := name == ""

	if byOrdinal {
		// Search by ordinal: ordinal = Base + index
		idx := int(ordinal) - ordBase
		if idx < 0 || idx >= nFuncs {
			return -1
		}
		rvaOff := funcsRVA + idx*4
		if !ValidatePtrBytes(buf, rvaOff, 4) {
			return -1
		}
		funcRVA := int(le.Uint32(buf[rvaOff:]))
		if !ValidatePtrBytes(buf, funcRVA, 1) {
			return -1
		}
		// check for forwarder
		if ForwarderNameLen(buf, funcRVA) > 1 {
			return -1
		}
		return funcRVA
	}

	// Search by name
	for i := 0; i < nNames; i++ {
		nameRVAOff := namesRVA + i*4
		if !ValidatePtrBytes(buf, nameRVAOff, 4) {
			return -1
		}
		nameRVA := int(le.Uint32(buf[nameRVAOff:]))
		if !ValidatePtrBytes(buf, nameRVA, 1) {
			continue
		}
		currName, ok := ReadCString(buf, nameRVA)
		if !ok {
			continue
		}
		if !stringsEqualCI(currName, name) {
			continue
		}
		// found — read ordinal index
		ordIdxOff := ordsRVA + i*2
		if !ValidatePtrBytes(buf, ordIdxOff, 2) {
			return -1
		}
		nameOrd := int(le.Uint16(buf[ordIdxOff:]))
		rvaOff := funcsRVA + nameOrd*4
		if !ValidatePtrBytes(buf, rvaOff, 4) {
			return -1
		}
		funcRVA := int(le.Uint32(buf[rvaOff:]))
		if !ValidatePtrBytes(buf, funcRVA, 1) {
			return -1
		}
		if ForwarderNameLen(buf, funcRVA) > 1 {
			return -1 // forwarder — cannot resolve locally
		}
		_ = modSize
		return funcRVA
	}
	return -1
}

// GetExportedNames returns a list of all exported names from buf's export directory.
func GetExportedNames(buf []byte) []string {
	ed := GetExportDirectory(buf)
	if ed == nil {
		return nil
	}
	nNames := int(ed.NumberOfNames)
	namesRVA := int(ed.AddressOfNames)
	var out []string
	for i := 0; i < nNames; i++ {
		rvaOff := namesRVA + i*4
		if !ValidatePtrBytes(buf, rvaOff, 4) {
			break
		}
		nameRVA := int(le.Uint32(buf[rvaOff:]))
		s, ok := ReadCString(buf, nameRVA)
		if !ok {
			break
		}
		out = append(out, s)
	}
	return out
}

// stringsEqualCI compares two ASCII strings case-insensitively.
func stringsEqualCI(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if ToLowercaseByte(a[i]) != ToLowercaseByte(b[i]) {
			return false
		}
	}
	return true
}
