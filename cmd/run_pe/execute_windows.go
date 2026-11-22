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

// ---------------------------------------------------------------------------
// Vectored Exception Handler — catches crashes on the payload thread so we
// get diagnostic output instead of a silent TerminateProcess.
// ---------------------------------------------------------------------------

var (
	ntdllVEH            = syscall.NewLazyDLL("ntdll.dll")
	procAddVEH          = ntdllVEH.NewProc("RtlAddVectoredExceptionHandler")
	procRemoveVEH       = ntdllVEH.NewProc("RtlRemoveVectoredExceptionHandler")
)

// EXCEPTION_RECORD layout (we only need the first few fields)
type exceptionRecord struct {
	ExceptionCode    uint32
	ExceptionFlags   uint32
	ExceptionRecord  uintptr // *exceptionRecord
	ExceptionAddress uintptr
	NumberParameters uint32
	_pad             uint32
	// ExceptionInformation [EXCEPTION_MAXIMUM_PARAMETERS]uintptr follows
}

// CONTEXT layout: we only care about Rip for diagnostics (offset 0xF8 on x64)
// Full CONTEXT is 1232 bytes on x64; we just read Rip from the right offset.

// EXCEPTION_POINTERS
type exceptionPointers struct {
	ExceptionRecord *exceptionRecord
	ContextRecord   uintptr // pointer to CONTEXT
}

// exceptionNames maps common exception codes to human-readable names.
var exceptionNames = map[uint32]string{
	0xC0000005: "ACCESS_VIOLATION",
	0xC0000008: "INVALID_HANDLE",
	0xC000001D: "ILLEGAL_INSTRUCTION",
	0xC0000025: "NONCONTINUABLE_EXCEPTION",
	0xC0000026: "INVALID_DISPOSITION",
	0xC000008C: "ARRAY_BOUNDS_EXCEEDED",
	0xC000008D: "FLOAT_DENORMAL_OPERAND",
	0xC000008E: "FLOAT_DIVIDE_BY_ZERO",
	0xC0000094: "INTEGER_DIVIDE_BY_ZERO",
	0xC0000096: "PRIVILEGED_INSTRUCTION",
	0xC00000FD: "STACK_OVERFLOW",
	0xC0000374: "HEAP_CORRUPTION",
	0xC0000409: "STACK_BUFFER_OVERRUN",
	0xC0000602: "UNKNOWN_SOFTWARE_EXCEPTION",
	0xE06D7363: "CPP_EXCEPTION (C++ throw)",
	0x406D1388: "THREAD_NAME_SET",
}

var payloadThreadID uint32

func installVEH() uintptr {
	cb := syscall.NewCallback(func(ptrExPtrs uintptr) uintptr {
		ep := (*exceptionPointers)(unsafe.Pointer(ptrExPtrs))
		rec := ep.ExceptionRecord
		code := rec.ExceptionCode

		// Skip benign exceptions we don't want to report
		// 0x406D1388 = SetThreadName (debugger helper), benign
		// First-chance C++ exceptions are also often benign (caught by __try)
		if code == 0x406D1388 {
			return 0 // EXCEPTION_CONTINUE_SEARCH
		}

		name, ok := exceptionNames[code]
		if !ok {
			name = "UNKNOWN"
		}

		rip := *(*uint64)(unsafe.Pointer(ep.ContextRecord + 0xF8))

		fmt.Printf("\n[!!] EXCEPTION on payload thread:\n")
		fmt.Printf("     Code    : 0x%08X (%s)\n", code, name)
		fmt.Printf("     Address : 0x%016X\n", rec.ExceptionAddress)
		fmt.Printf("     RIP     : 0x%016X\n", rip)

		if code == 0xC0000005 { // ACCESS_VIOLATION
			// NumberParameters >= 2: [0]=read/write, [1]=target address
			if rec.NumberParameters >= 2 {
				infoBase := uintptr(unsafe.Pointer(rec)) + 40 // skip to ExceptionInformation
				rwFlag := *(*uintptr)(unsafe.Pointer(infoBase))
				targetAddr := *(*uintptr)(unsafe.Pointer(infoBase + 8))
				rwStr := "read"
				if rwFlag == 1 {
					rwStr = "write"
				} else if rwFlag == 8 {
					rwStr = "DEP (execute)"
				}
				fmt.Printf("     Detail  : %s at 0x%016X\n", rwStr, targetAddr)
			}
		}

		// Print whether the fault is inside the mapped PE
		peBase := uintptr(peLoadedBase)
		if rec.ExceptionAddress >= peBase && rec.ExceptionAddress < peBase+0x100000 {
			offset := rec.ExceptionAddress - peBase
			fmt.Printf("     → Inside mapped PE at offset +0x%X\n", offset)
		} else {
			fmt.Printf("     → Outside mapped PE (system DLL or other)\n")
		}

		return 0 // EXCEPTION_CONTINUE_SEARCH — let normal handling proceed
	})

	h, _, _ := procAddVEH.Call(1, cb) // 1 = first handler
	return h
}

func removeVEH(h uintptr) {
	if h != 0 {
		procRemoveVEH.Call(h)
	}
}

func executePayload(ep []byte, epVA uint64) {
	_ = ep
	fmt.Printf("[*] Calling entry point at 0x%016X …\n", epVA)

	// Install a Vectored Exception Handler to catch crashes on the
	// payload thread — without this, an unhandled exception silently
	// terminates the entire process before we can print diagnostics.
	vehHandle := installVEH()
	defer removeVEH(vehHandle)
	fmt.Println("[+] Installed Vectored Exception Handler for crash diagnostics")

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

	// --- Probe resources ---
	procFindResourceW := syscall.NewLazyDLL("kernel32.dll").NewProc("FindResourceExW")
	res, _, _ := procFindResourceW.Call(base, uintptr(24), uintptr(1), 0)
	if res != 0 {
		fmt.Println("[+] FindResourceExW(RT_MANIFEST, 1) succeeded — resources accessible!")
	} else {
		fmt.Println("[*] FindResourceExW(RT_MANIFEST, 1) returned NULL")
	}
	resIcon, _, _ := procFindResourceW.Call(base, uintptr(14), uintptr(1), 0)
	if resIcon != 0 {
		fmt.Println("[+] FindResourceExW(RT_GROUP_ICON, 1) succeeded")
	} else {
		resIcon2, _, _ := procFindResourceW.Call(base, uintptr(14), uintptr(2), 0)
		if resIcon2 != 0 {
			fmt.Println("[+] FindResourceExW(RT_GROUP_ICON, 2) succeeded")
		}
	}

	// --- Dump GetStartupInfoW to check nCmdShow ---
	type startupInfo struct {
		Cb            uint32
		_reserved1    *uint16
		_desktop      *uint16
		_title        *uint16
		X             uint32
		Y             uint32
		XSize         uint32
		YSize         uint32
		XCountChars   uint32
		YCountChars   uint32
		FillAttribute uint32
		Flags         uint32
		ShowWindow    uint16
		_cbReserved2  uint16
		_lpReserved2  *byte
		StdInput      uintptr
		StdOutput     uintptr
		StdError      uintptr
	}
	var si startupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	procGetStartupInfoW := k32.NewProc("GetStartupInfoW")
	procGetStartupInfoW.Call(uintptr(unsafe.Pointer(&si)))
	fmt.Printf("[*] GetStartupInfoW: Flags=0x%X, ShowWindow=%d\n", si.Flags, si.ShowWindow)
	if si.Flags&0x01 != 0 { // STARTF_USESHOWWINDOW
		fmt.Printf("[*]   STARTF_USESHOWWINDOW is SET → nCmdShow=%d", si.ShowWindow)
		switch si.ShowWindow {
		case 0:
			fmt.Println(" (SW_HIDE — this is the problem!)")
		case 1:
			fmt.Println(" (SW_SHOWNORMAL)")
		case 5:
			fmt.Println(" (SW_SHOW)")
		default:
			fmt.Println()
		}
	} else {
		fmt.Println("[*]   STARTF_USESHOWWINDOW is NOT set → CRT uses SW_SHOWDEFAULT (10)")
	}

	// --- Set our own unhandled exception filter to prevent silent termination ---
	procSetUEF := k32ForExec.NewProc("SetUnhandledExceptionFilter")
	uefCB := syscall.NewCallback(func(ptrExPtrs uintptr) uintptr {
		ep2 := (*exceptionPointers)(unsafe.Pointer(ptrExPtrs))
		rec := ep2.ExceptionRecord
		name, ok := exceptionNames[rec.ExceptionCode]
		if !ok {
			name = "UNKNOWN"
		}
		fmt.Printf("\n[!!] UNHANDLED EXCEPTION — process would normally terminate:\n")
		fmt.Printf("     Code    : 0x%08X (%s)\n", rec.ExceptionCode, name)
		fmt.Printf("     Address : 0x%016X\n", rec.ExceptionAddress)
		fmt.Println("[!!] The payload crashed. This PE cannot run via reflective loading.")
		fmt.Println("     If this is modern notepad.exe (WinRT/XAML), try a classic Win32 app instead.")
		// Return EXCEPTION_EXECUTE_HANDLER (1) to prevent TerminateProcess
		// and let the thread exit "gracefully"
		return 1
	})
	procSetUEF.Call(uefCB)

	// --- Launch the PE on a native thread ---
	var threadID uint32
	h, _, err := procCreateThread.Call(
		0, 0, uintptr(epVA), 0, 0,
		uintptr(unsafe.Pointer(&threadID)),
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

	payloadThreadID = threadID
	fmt.Printf("[+] Thread %d started, waiting …\n", threadID)

	// Wait 3 seconds, then enumerate windows to diagnose
	const WAIT_TIMEOUT = 0x00000102
	r, _, _ := procWaitForSingleObject.Call(h, 3000)
	if r == WAIT_TIMEOUT {
		fmt.Println("[*] Thread still alive after 3s — enumerating windows …")

		user32 := syscall.NewLazyDLL("user32.dll")
		procEnumThreadWindows := user32.NewProc("EnumThreadWindows")
		procGetClassNameW := user32.NewProc("GetClassNameW")
		procGetWindowTextW := user32.NewProc("GetWindowTextW")
		procIsWindowVisible := user32.NewProc("IsWindowVisible")
		procShowWindowSW := user32.NewProc("ShowWindow")
		procSetFgWindow := user32.NewProc("SetForegroundWindow")

		type enumResult struct {
			count int
		}
		var threadRes enumResult

		// Check windows on the PE's thread
		threadCB := syscall.NewCallback(func(hwnd uintptr, lParam uintptr) uintptr {
			data := (*enumResult)(unsafe.Pointer(lParam))
			data.count++

			var className [256]uint16
			procGetClassNameW.Call(hwnd, uintptr(unsafe.Pointer(&className[0])), 256)
			cls := syscall.UTF16ToString(className[:])

			var title [256]uint16
			procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&title[0])), 256)
			ttl := syscall.UTF16ToString(title[:])

			vis, _, _ := procIsWindowVisible.Call(hwnd)

			fmt.Printf("    [thread] HWND=0x%X class=%q title=%q visible=%v\n",
				hwnd, cls, ttl, vis != 0)

			if vis == 0 {
				fmt.Println("    → Forcing ShowWindow(SW_SHOW) + SetForegroundWindow")
				procShowWindowSW.Call(hwnd, 5)  // SW_SHOW
				procSetFgWindow.Call(hwnd)
			}
			return 1
		})
		procEnumThreadWindows.Call(uintptr(threadID), threadCB, uintptr(unsafe.Pointer(&threadRes)))

		if threadRes.count == 0 {
			fmt.Println("[*] No windows on PE thread — scanning all process windows …")

			procEnumWindows := user32.NewProc("EnumWindows")
			procGetWindowThreadProcessId := user32.NewProc("GetWindowThreadProcessId")
			myPid, _, _ := k32.NewProc("GetCurrentProcessId").Call()

			var procWide uint32
			allCB := syscall.NewCallback(func(hwnd uintptr, lParam uintptr) uintptr {
				procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&procWide)))
				if uintptr(procWide) == myPid {
					var className [256]uint16
					procGetClassNameW.Call(hwnd, uintptr(unsafe.Pointer(&className[0])), 256)
					cls := syscall.UTF16ToString(className[:])
					var title [256]uint16
					procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&title[0])), 256)
					ttl := syscall.UTF16ToString(title[:])
					vis, _, _ := procIsWindowVisible.Call(hwnd)
					fmt.Printf("    [process] HWND=0x%X class=%q title=%q visible=%v\n",
						hwnd, cls, ttl, vis != 0)
				}
				return 1
			})
			procEnumWindows.Call(allCB, 0)
		} else {
			fmt.Printf("[*] Found %d window(s) on thread %d\n", threadRes.count, threadID)
		}

		fmt.Println("[*] Waiting indefinitely (close notepad to exit) …")
		const INFINITE = 0xFFFFFFFF
		procWaitForSingleObject.Call(h, INFINITE)
	} else {
		fmt.Println("[!] Thread exited within 3 seconds — likely a startup failure")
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
