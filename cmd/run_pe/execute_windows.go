//go:build windows

package main

import (
	"fmt"
	"syscall"
	"unsafe"
)

// peLoadedBase must be set by main.go to the mapped PE's base VA
// before calling executePayload.
var peLoadedBase uint64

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

	// --- Diagnostics: verify PEB patch and key APIs ---
	base := uintptr(peLoadedBase)

	// Check that the PE header at our mapped base is valid
	if *(*uint16)(unsafe.Pointer(base)) == 0x5A4D { // "MZ"
		fmt.Println("[+] MZ signature valid at mapped base")
	} else {
		fmt.Printf("[-] BAD: no MZ at mapped base 0x%X (got 0x%X)\n",
			base, *(*uint16)(unsafe.Pointer(base)))
	}

	// Patch PEB.ImageBaseAddress
	oldBase, pebOk := patchPEBImageBase(base)
	if pebOk {
		fmt.Printf("[+] Patched PEB.ImageBaseAddress: 0x%X → 0x%X\n", oldBase, base)
	} else {
		fmt.Println("[-] Warning: could not patch PEB.ImageBaseAddress")
	}

	// Verify GetModuleHandle(NULL) now returns our base
	k32 := syscall.NewLazyDLL("kernel32.dll")
	procGetModuleHandleW := k32.NewProc("GetModuleHandleW")
	gmh, _, _ := procGetModuleHandleW.Call(0)
	fmt.Printf("[*] GetModuleHandle(NULL) = 0x%X (expect 0x%X) → %s\n",
		gmh, base, map[bool]string{true: "MATCH", false: "MISMATCH"}[gmh == base])

	// Check if we can find resources in the mapped PE
	procFindResourceW := syscall.NewLazyDLL("kernel32.dll").NewProc("FindResourceExW")
	// RT_MANIFEST = 24, resource ID 1
	res, _, _ := procFindResourceW.Call(base, uintptr(1), uintptr(24), 0)
	if res != 0 {
		fmt.Println("[+] FindResourceExW(RT_MANIFEST) succeeded — resources accessible")
	} else {
		fmt.Println("[*] FindResourceExW(RT_MANIFEST) returned NULL (may not have manifest, that's ok)")
	}

	// Try to find notepad's icon (usually resource ID 2 or similar, RT_GROUP_ICON = 14)
	resIcon, _, _ := procFindResourceW.Call(base, uintptr(2), uintptr(14), 0)
	if resIcon != 0 {
		fmt.Println("[+] FindResourceExW(RT_GROUP_ICON) succeeded — icon resources accessible")
	} else {
		fmt.Println("[*] FindResourceExW(RT_GROUP_ICON, id=2) returned NULL")
		// Try ID 1
		resIcon2, _, _ := procFindResourceW.Call(base, uintptr(1), uintptr(14), 0)
		if resIcon2 != 0 {
			fmt.Println("[+] FindResourceExW(RT_GROUP_ICON, id=1) succeeded")
		}
	}

	// --- Launch the thread ---
	var threadID uint32
	h, _, err := procCreateThread.Call(
		0,                                  // lpSecurityAttributes
		0,                                  // dwStackSize (default 1 MB)
		uintptr(epVA),                      // lpStartAddress = PE entry point
		0,                                  // lpParameter
		0,                                  // dwCreationFlags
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

	// Wait 5 seconds first to see if the thread exits quickly (crash/silent failure)
	const WAIT_TIMEOUT = 0x00000102
	r, _, _ := procWaitForSingleObject.Call(h, 5000)
	if r == WAIT_TIMEOUT {
		fmt.Println("[*] Thread still alive after 5s — waiting indefinitely (close notepad to exit)")
		const INFINITE = 0xFFFFFFFF
		procWaitForSingleObject.Call(h, INFINITE)
	} else {
		fmt.Println("[!] Thread exited within 5 seconds — likely a startup failure")
	}

	// Restore PEB
	if pebOk {
		restorePEBImageBase(oldBase)
		fmt.Println("[+] Restored PEB.ImageBaseAddress")
	}

	var exitCode uint32
	procGetExitCodeThread.Call(h, uintptr(unsafe.Pointer(&exitCode)))
	procCloseHandle.Call(h)

	fmt.Printf("[+] Entry point thread exited with code %d (0x%X)\n", exitCode, exitCode)
}
