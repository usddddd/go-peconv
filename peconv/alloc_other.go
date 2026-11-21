//go:build !windows

package peconv

// alloc_other.go — non-Windows fallback: plain Go heap allocation.
// AllocPeBuffer / FreePeBuffer still compile on Linux/macOS for analysis tools.

func AllocPeBuffer(size int, protect uint32, desiredBase uintptr) []byte {
	if size <= 0 {
		return nil
	}
	return make([]byte, size)
}

func FreePeBuffer(_ []byte) bool {
	return true // GC handles it
}
