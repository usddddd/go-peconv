//go:build !windows

package main

import "fmt"

// peLoadedBase must match the declaration in execute_windows.go so that
// main.go compiles on every platform.
var peLoadedBase uint64

// executePayload is a no-op on non-Windows platforms because the mapped
// memory is not executable (allocated via make, not VirtualAlloc).
// Use pe_parser or the dump written by printDumpPrompt for static analysis.
func executePayload(ep []byte, epVA uint64) {
	fmt.Printf("[!] Execution skipped on this platform (ep=0x%016X).\n", epVA)
	fmt.Println("    The mapped image has been dumped to payload_dump.bin for analysis.")
	printDumpPrompt(ep, epVA) // reuse the dump helper with ep as the base slice
}
