package peconv

// util.go — miscellaneous helpers (port of util.cpp / util.h)

// RoundUpToUnit rounds v up to the nearest multiple of unit.
// unit must be a power-of-two > 0 for the bitwise fast-path; falls back to
// the modulo form otherwise.
func RoundUpToUnit(v, unit uint32) uint32 {
	if unit == 0 {
		return v
	}
	if unit&(unit-1) == 0 {
		// power-of-two fast path
		return (v + unit - 1) & ^(unit - 1)
	}
	rem := v % unit
	if rem == 0 {
		return v
	}
	return v + (unit - rem)
}

// AlignDown rounds v down to the nearest multiple of align.
func AlignDown(v, align uint32) uint32 {
	if align == 0 {
		return v
	}
	return v - (v % align)
}

// ToLowercase converts a wide (UTF-16LE) character to lower case.
// Only handles the ASCII range; returns c unchanged otherwise.
func ToLowercase(c uint16) uint16 {
	if c >= 'A' && c <= 'Z' {
		return c - 'A' + 'a'
	}
	return c
}

// ToLowercaseByte is the byte (ASCII) version.
func ToLowercaseByte(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c - 'A' + 'a'
	}
	return c
}

// MaskToDWORD truncates a 64-bit value to 32 bits (mirrors MASK_TO_DWORD).
func MaskToDWORD(v uint64) uint32 {
	return uint32(v & 0xFFFFFFFF)
}

// GetDLLShortname strips the path and extension from a DLL name.
// "C:\\Windows\\System32\\kernel32.dll" → "kernel32"
func GetDLLShortname(name string) string {
	// strip path
	start := 0
	for i := len(name) - 1; i >= 0; i-- {
		if name[i] == '\\' || name[i] == '/' {
			start = i + 1
			break
		}
	}
	s := name[start:]
	// strip extension
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '.' {
			s = s[:i]
			break
		}
	}
	return s
}

// NamesMatch compares two strings case-insensitively, matching from the end
// (so "kernel32" matches "C:\\Windows\\System32\\kernel32.dll").
// Mirrors the is_wanted_module logic in peb_lookup.cpp.
func NamesMatch(currName, wantedName string) bool {
	if len(wantedName) == 0 || len(currName) == 0 {
		return false
	}
	ci := len(currName) - 1
	wi := len(wantedName) - 1
	for wi >= 0 {
		if ToLowercaseByte(currName[ci]) != ToLowercaseByte(wantedName[wi]) {
			return false
		}
		if wi == 0 {
			// entire wanted consumed
			if ci == 0 {
				return true
			}
			return currName[ci-1] == '\\' || currName[ci-1] == '/'
		}
		ci--
		wi--
		if ci < 0 {
			return false
		}
	}
	return false
}
