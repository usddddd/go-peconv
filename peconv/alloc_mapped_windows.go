//go:build windows

package peconv

// allocMappedBuffer allocates executable memory via VirtualAlloc for PE mapping.
// Tries desiredBase first; falls back to any address if that fails.
func allocMappedBuffer(size int, desiredBase uintptr) []byte {
	// Try the requested base first
	if desiredBase != 0 {
		buf := AllocPeBuffer(size, PAGE_EXECUTE_READWRITE, desiredBase)
		if buf != nil {
			return buf
		}
	}
	// Fall back to any available address
	return AllocPeBuffer(size, PAGE_EXECUTE_READWRITE, 0)
}
