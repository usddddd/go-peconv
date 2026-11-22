//go:build windows

package main

import "syscall"

var procGetProcAddress = syscall.NewLazyDLL("kernel32.dll").NewProc("GetProcAddress")
var procRtlAddFunctionTable = syscall.NewLazyDLL("ntdll.dll").NewProc("RtlAddFunctionTable")
var procFlushInstructionCache = syscall.NewLazyDLL("kernel32.dll").NewProc("FlushInstructionCache")

func loadedDLLBase(dllName string) uint64 {
	dll, err := syscall.LoadDLL(dllName)
	if err != nil {
		return 0
	}
	return uint64(dll.Handle)
}

func resolveImport(libName, funcName string, ordinal uint16) uint64 {
	dll, err := syscall.LoadDLL(libName)
	if err != nil {
		return 0
	}
	if funcName != "" {
		proc, err := dll.FindProc(funcName)
		if err != nil {
			return 0
		}
		return uint64(proc.Addr())
	}
	// Ordinal-only import: use GetProcAddress with MAKEINTRESOURCE(ordinal)
	r, _, _ := procGetProcAddress.Call(uintptr(dll.Handle), uintptr(ordinal))
	return uint64(r)
}

// registerExceptionHandlers calls RtlAddFunctionTable to register
// the PE's .pdata (RUNTIME_FUNCTION entries) with the Windows x64
// exception dispatcher.  Without this, any SEH frame in the loaded
// PE (including the CRT's __scrt_common_main_seh) will crash on
// the first exception because RtlLookupFunctionEntry won't find
// the unwind data.
func registerExceptionHandlers(pdataAddr uintptr, entryCount uint32, baseAddr uintptr) bool {
	r, _, _ := procRtlAddFunctionTable.Call(pdataAddr, uintptr(entryCount), baseAddr)
	return r != 0
}

// flushICache calls FlushInstructionCache for the mapped region.
// On x86-64 this is usually a no-op but the Windows loader does it,
// and some security mitigations rely on it.
func flushICache(baseAddr uintptr, size uintptr) {
	const currentProcess = ^uintptr(0) // pseudo-handle = -1
	procFlushInstructionCache.Call(currentProcess, baseAddr, size)
}
