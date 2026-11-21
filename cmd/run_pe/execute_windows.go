//go:build windows

package main

import (
	"fmt"
	"unsafe"
)

// executePayload calls the PE entry point as a plain void function.
// The mapped slice must have been allocated with VirtualAlloc(PAGE_EXECUTE_READWRITE),
// which LoadPEFromBytes does on Windows via AllocPeBuffer.
func executePayload(ep []byte, epVA uint64) {
	fmt.Printf("[*] Calling entry point at 0x%016X …\n", epVA)
	// Cast the first byte of the executable slice to a function pointer.
	// This is only safe because:
	//   1. AllocPeBuffer used VirtualAlloc(PAGE_EXECUTE_READWRITE).
	//   2. We verified all imports are resolved above.
	fn := *(*func())(unsafe.Pointer(&ep))
	fn()
	fmt.Println("[+] Entry point returned.")
}
