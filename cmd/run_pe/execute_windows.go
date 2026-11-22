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

	base := uintptr(peLoadedBase)

	// --- Verify MZ signature ---
	if *(*uint16)(unsafe.Pointer(base)) == 0x5A4D {
		fmt.Println("[+] MZ signature valid at mapped base")
	} else {
		fmt.Printf("[-] BAD: no MZ at mapped base 0x%X (got 0x%X)\n",
			base, *(*uint16)(unsafe.Pointer(base)))
	}

	// --- Read SizeOfImage from PE header ---
	eLfanew := *(*uint32)(unsafe.Pointer(base + 0x3C))
	sizeOfImage := *(*uint32)(unsafe.Pointer(base + uintptr(eLfanew) + 0x50))
	fmt.Printf("[*] PE SizeOfImage = 0x%X\n", sizeOfImage)

	// --- Patch PEB.ImageBaseAddress ---
	oldBase, pebOk := patchPEBImageBase(base)
	if pebOk {
		fmt.Printf("[+] Patched PEB.ImageBaseAddress: 0x%X → 0x%X\n", oldBase, base)
	} else {
		fmt.Println("[-] Warning: could not patch PEB.ImageBaseAddress")
	}

	// --- Patch the EXE's LDR_DATA_TABLE_ENTRY ---
	// This makes FindResourceExW (and all resource APIs) work, because
	// modern Windows validates HMODULE against the PEB loader tables.
	ldrOk := patchLoaderEntry(oldBase, base, uintptr(epVA), sizeOfImage)
	if ldrOk {
		fmt.Println("[+] Patched EXE LDR_DATA_TABLE_ENTRY (DllBase, EntryPoint, SizeOfImage)")
	} else {
		fmt.Println("[-] Warning: could not find/patch EXE LDR entry")
	}

	// --- Verify GetModuleHandle(NULL) ---
	k32 := syscall.NewLazyDLL("kernel32.dll")
	procGetModuleHandleW := k32.NewProc("GetModuleHandleW")
	gmh, _, _ := procGetModuleHandleW.Call(0)
	fmt.Printf("[*] GetModuleHandle(NULL) = 0x%X (expect 0x%X) → %s\n",
		gmh, base, map[bool]string{true: "MATCH", false: "MISMATCH"}[gmh == base])

	// --- Probe resources (parameter order: hModule, lpType, lpName, wLanguage) ---
	procFindResourceW := syscall.NewLazyDLL("kernel32.dll").NewProc("FindResourceExW")
	// RT_MANIFEST = 24, name = 1
	res, _, _ := procFindResourceW.Call(base, uintptr(24), uintptr(1), 0)
	if res != 0 {
		fmt.Println("[+] FindResourceExW(RT_MANIFEST, 1) succeeded — resources accessible!")
	} else {
		fmt.Println("[*] FindResourceExW(RT_MANIFEST, 1) returned NULL")
	}

	// RT_GROUP_ICON = 14, name = 1
	resIcon, _, _ := procFindResourceW.Call(base, uintptr(14), uintptr(1), 0)
	if resIcon != 0 {
		fmt.Println("[+] FindResourceExW(RT_GROUP_ICON, 1) succeeded — icon resources accessible!")
	} else {
		fmt.Println("[*] FindResourceExW(RT_GROUP_ICON, 1) returned NULL")
		// Try name = 2
		resIcon2, _, _ := procFindResourceW.Call(base, uintptr(14), uintptr(2), 0)
		if resIcon2 != 0 {
			fmt.Println("[+] FindResourceExW(RT_GROUP_ICON, 2) succeeded")
		}
	}

	// --- Launch the PE on a native thread ---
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
		if ldrOk {
			restoreLoaderEntry()
		}
		if pebOk {
			restorePEBImageBase(oldBase)
		}
		return
	}

	fmt.Printf("[+] Thread %d started, waiting …\n", threadID)

	// Wait 5 seconds first to see if the thread exits quickly
	const WAIT_TIMEOUT = 0x00000102
	r, _, _ := procWaitForSingleObject.Call(h, 5000)
	if r == WAIT_TIMEOUT {
		fmt.Println("[*] Thread still alive after 5s — waiting indefinitely (close notepad to exit)")
		const INFINITE = 0xFFFFFFFF
		procWaitForSingleObject.Call(h, INFINITE)
	} else {
		fmt.Println("[!] Thread exited within 5 seconds — likely a startup failure")
	}

	// --- Restore everything ---
	if ldrOk {
		restoreLoaderEntry()
		fmt.Println("[+] Restored LDR_DATA_TABLE_ENTRY")
	}
	if pebOk {
		restorePEBImageBase(oldBase)
		fmt.Println("[+] Restored PEB.ImageBaseAddress")
	}

	var exitCode uint32
	procGetExitCodeThread.Call(h, uintptr(unsafe.Pointer(&exitCode)))
	procCloseHandle.Call(h)

	fmt.Printf("[+] Entry point thread exited with code %d (0x%X)\n", exitCode, exitCode)
}
