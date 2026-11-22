//go:build !windows

package peconv

// allocMappedBuffer on non-Windows platforms uses make() — the image won't be
// executable, but this path is used for static analysis only.
func allocMappedBuffer(size int, desiredBase uintptr) []byte {
	_ = desiredBase // cannot honor on non-Windows
	return make([]byte, size)
}
