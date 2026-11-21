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
	_ = ep // ep unused on windows loader
	fmt.Printf("[*] Calling entry point at 0x%016X …\n", epVA)
	type voidFunc func()

	// epVA is a VirtualAlloc'd address - not GC-managed, safe to user as uintptr

	fnPtr := unsafe.Pointer(uintptr(epVA))
	fn := *(*func())(unsafe.Pointer(&fnPtr))
	fn()
	fmt.Println("[+] Entry point returned.")
}
