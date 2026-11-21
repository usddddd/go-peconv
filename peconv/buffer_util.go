package peconv

// buffer_util.go — bounds-checking helpers (port of buffer_util.cpp / buffer_util.h)
//
// ValidatePtr returns true when the field [fieldBgn, fieldBgn+fieldSize) lies
// entirely within [bufBgn, bufBgn+bufSize).  Both bgn offsets are byte indices
// into the same underlying slice.
//
// In C the function takes raw pointers; here we work with slices and offsets so
// no unsafe is needed.

// ValidatePtr checks whether the range [off, off+size) is wholly contained in
// a buffer of length bufLen.
func ValidatePtr(bufLen, off, size int) bool {
	if off < 0 || size < 0 || bufLen < 0 {
		return false
	}
	end := off + size
	if end < off { // overflow
		return false
	}
	return end <= bufLen
}

// ValidatePtrBytes is the slice-centric variant: it checks that
// buf[off : off+size] is a valid sub-slice.
func ValidatePtrBytes(buf []byte, off, size int) bool {
	return ValidatePtr(len(buf), off, size)
}

// IsPadding returns true if every byte in buf[off:off+size] equals pad.
func IsPadding(buf []byte, off, size int, pad byte) bool {
	if !ValidatePtrBytes(buf, off, size) {
		return false
	}
	for _, b := range buf[off : off+size] {
		if b != pad {
			return false
		}
	}
	return true
}

// IsValidString returns true when buf[off:] starts with a NUL-terminated ASCII
// string that fits entirely within buf.
func IsValidString(buf []byte, off int) bool {
	if off < 0 || off >= len(buf) {
		return false
	}
	for i := off; i < len(buf); i++ {
		if buf[i] == 0 {
			return true
		}
	}
	return false // no NUL terminator found before end of buffer
}

// ReadCString reads a NUL-terminated string from buf starting at off.
// Returns "" and false if off is out of range or no terminator is found.
func ReadCString(buf []byte, off int) (string, bool) {
	if off < 0 || off >= len(buf) {
		return "", false
	}
	for i := off; i < len(buf); i++ {
		if buf[i] == 0 {
			return string(buf[off:i]), true
		}
	}
	return "", false
}

// ForwarderNameLen returns the length of a potential forwarder name string
// starting at off.  A forwarder name contains exactly one '.'.
// Returns 0 if the string is not a forwarder name.
func ForwarderNameLen(buf []byte, off int) int {
	if !IsValidString(buf, off) {
		return 0
	}
	dots := 0
	length := 0
	for i := off; i < len(buf) && buf[i] != 0; i++ {
		if buf[i] == '.' {
			dots++
		}
		length++
	}
	if dots == 1 {
		return length
	}
	return 0
}
