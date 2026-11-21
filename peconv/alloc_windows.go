//go:build windows

package peconv

// alloc_windows.go — Windows VirtualAlloc / VirtualFree wrappers
// These mirror the alloc_pe_buffer / free_pe_buffer helpers from buffer_util.cpp.
// Only compiled on Windows; all other platforms use the pure-Go fallbacks in
// alloc_other.go.

import (
	"syscall"
	"unsafe"
)

var (
	modKernel32    = syscall.NewLazyDLL("kernel32.dll")
	procVirtualAlloc = modKernel32.NewProc("VirtualAlloc")
	procVirtualFree  = modKernel32.NewProc("VirtualFree")
)

const (
	MEM_COMMIT   = 0x1000
	MEM_RESERVE  = 0x2000
	MEM_RELEASE  = 0x8000

	PAGE_READWRITE          = 0x04
	PAGE_EXECUTE_READWRITE  = 0x40
)

// AllocPeBuffer allocates size bytes of virtual memory at desiredBase (or any
// address when desiredBase is 0).  protect is a PAGE_* constant.
// Returns the allocated slice, or nil on failure.
func AllocPeBuffer(size int, protect uint32, desiredBase uintptr) []byte {
	r, _, _ := procVirtualAlloc.Call(desiredBase, uintptr(size),
		MEM_COMMIT|MEM_RESERVE, uintptr(protect))
	if r == 0 {
		return nil
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(r)), size)
}

// FreePeBuffer releases a buffer previously allocated by AllocPeBuffer.
func FreePeBuffer(buf []byte) bool {
	if len(buf) == 0 {
		return true
	}
	r, _, _ := procVirtualFree.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		0,
		MEM_RELEASE,
	)
	return r != 0
}
