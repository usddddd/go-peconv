package peconv

// tls_parser.go — TLS directory parsing (port of tls_parser.cpp / tls_parser.h)

// ListTLSCallbacks returns the list of TLS callback addresses (as RVAs within
// buf).  relocValues may be nil or empty; when provided it is used to
// distinguish VA values from plain RVAs in the callback list pointer.
func ListTLSCallbacks(buf []byte, relocValues map[uint64]struct{}) []uint32 {
	dd := GetDirectoryEntry(buf, DirTLS)
	if dd == nil || dd.VirtualAddress == 0 {
		return nil
	}
	tlsOff := int(dd.VirtualAddress)
	is64 := Is64Bit(buf)

	var callbacksAddr uint64
	if is64 {
		if !ValidatePtrBytes(buf, tlsOff, 40) { // sizeof IMAGE_TLS_DIRECTORY64
			return nil
		}
		// AddressOfCallBacks is at offset 24 in TLS64
		callbacksAddr = le.Uint64(buf[tlsOff+24:])
	} else {
		if !ValidatePtrBytes(buf, tlsOff, 24) { // sizeof IMAGE_TLS_DIRECTORY32
			return nil
		}
		// AddressOfCallBacks is at offset 12 in TLS32
		callbacksAddr = uint64(le.Uint32(buf[tlsOff+12:]))
	}
	if callbacksAddr == 0 {
		return nil
	}

	cbRVA, ok := VirtualAddrToRVA(buf, callbacksAddr, relocValues)
	if !ok {
		return nil
	}

	var out []uint32
	cbOff := int(cbRVA)
	step := 4
	if is64 {
		step = 8
	}
	for {
		if !ValidatePtrBytes(buf, cbOff, step) {
			break
		}
		var val uint64
		if is64 {
			val = le.Uint64(buf[cbOff:])
		} else {
			val = uint64(le.Uint32(buf[cbOff:]))
		}
		if val == 0 {
			break
		}
		rva, ok := VirtualAddrToRVA(buf, val, relocValues)
		if ok {
			out = append(out, rva)
		}
		cbOff += step
	}
	return out
}
