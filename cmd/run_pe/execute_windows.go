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

	// Patch PEB.ImageBaseAddress so GetModuleHandle(NULL) returns
	// our mapped PE's base.  Without this, the CRT passes the Go
	// process's exe as HINSTANCE to WinMain, and every resource
	// lookup (icons, menus, dialogs, strings) fails silently —
	// the window never appears.
	mappedBase := uintptr(epVA) - 0x19C0 // entry RVA from the PE header
	// A cleaner approach: caller passes base; for now, derive from epVA.
	// Actually, let's use a package-level variable set by main.go.
	// We'll fall back to this calculation.

	oldBase, pebOk := patchPEBImageBase(uintptr(peLoadedBase))
	if pebOk {
		fmt.Printf("[+] Patched PEB.ImageBaseAddress: 0x%X → 0x%X\n", oldBase, peLoadedBase)
	} else {
		fmt.Println("[-] Warning: could not patch PEB.ImageBaseAddress")
	}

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
		if pebOk {
			restorePEBImageBase(oldBase)
		}
		return
	}

	fmt.Printf("[+] Thread %d started, waiting …\n", threadID)

	const INFINITE = 0xFFFFFFFF
	procWaitForSingleObject.Call(h, INFINITE)

	// Restore PEB before we do anything else
	if pebOk {
		restorePEBImageBase(oldBase)
		fmt.Println("[+] Restored PEB.ImageBaseAddress")
	}

	var exitCode uint32
	procGetExitCodeThread.Call(h, uintptr(unsafe.Pointer(&exitCode)))
	procCloseHandle.Call(h)

	fmt.Printf("[+] Entry point thread exited with code %d\n", exitCode)
}
