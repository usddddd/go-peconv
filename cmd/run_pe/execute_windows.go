//go:build windows

package main

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	k32ForExec              = syscall.NewLazyDLL("kernel32.dll")
	procCreateThread        = k32ForExec.NewProc("CreateThread")
	procWaitForSingleObject = k32ForExec.NewProc("WaitForSingleObject")
	procCloseHandle         = k32ForExec.NewProc("CloseHandle")
	procGetExitCodeThread   = k32ForExec.NewProc("GetExitCodeThread")
)

func executePayload(ep []byte, epVA uint64) {
	_ = ep
	fmt.Printf("[*] Calling entry point at 0x%016X …\n", epVA)

	// We MUST call the PE entry point from a raw Windows thread,
	// NOT from a Go goroutine.
	//
	// Go installs a process-wide Vectored Exception Handler (VEH).
	// VEH always fires before SEH.  The PE's CRT startup wraps
	// everything in __try/__except (__scrt_common_main_seh), but
	// when the entry point runs on a goroutine, Go's VEH intercepts
	// every exception first, sees it happened on a Go-managed
	// thread, and panics: "unexpected fault address 0xffffffffffffffff".
	//
	// A raw CreateThread has no associated goroutine or Go 'm',
	// so Go's VEH returns EXCEPTION_CONTINUE_SEARCH and the PE's
	// own SEH handles the exception normally.

	var threadID uint32
	h, _, err := procCreateThread.Call(
		0,                                  // lpSecurityAttributes
		0,                                  // dwStackSize (default 1 MB)
		uintptr(epVA),                      // lpStartAddress = PE entry point
		0,                                  // lpParameter (CRT entry ignores it)
		0,                                  // dwCreationFlags (start immediately)
		uintptr(unsafe.Pointer(&threadID)), // lpThreadId
	)
	if h == 0 {
		fmt.Printf("[-] CreateThread failed: %v\n", err)
		return
	}

	fmt.Printf("[+] Thread %d started, waiting …\n", threadID)

	// Wait indefinitely.  For a GUI app like notepad, the thread
	// runs until the user closes the window.  The CRT then calls
	// ExitProcess which terminates everything — that's expected.
	const INFINITE = 0xFFFFFFFF
	procWaitForSingleObject.Call(h, INFINITE)

	var exitCode uint32
	procGetExitCodeThread.Call(h, uintptr(unsafe.Pointer(&exitCode)))
	procCloseHandle.Call(h)

	fmt.Printf("[+] Entry point thread exited with code %d\n", exitCode)
}
