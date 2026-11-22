//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

var procGetProcAddress = syscall.NewLazyDLL("kernel32.dll").NewProc("GetProcAddress")
var procRtlAddFunctionTable = syscall.NewLazyDLL("ntdll.dll").NewProc("RtlAddFunctionTable")
var procFlushInstructionCache = syscall.NewLazyDLL("kernel32.dll").NewProc("FlushInstructionCache")
var procNtQueryInformationProcess = syscall.NewLazyDLL("ntdll.dll").NewProc("NtQueryInformationProcess")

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
// exception dispatcher.
func registerExceptionHandlers(pdataAddr uintptr, entryCount uint32, baseAddr uintptr) bool {
	r, _, _ := procRtlAddFunctionTable.Call(pdataAddr, uintptr(entryCount), baseAddr)
	return r != 0
}

// flushICache calls FlushInstructionCache for the mapped region.
func flushICache(baseAddr uintptr, size uintptr) {
	const currentProcess = ^uintptr(0)
	procFlushInstructionCache.Call(currentProcess, baseAddr, size)
}

// PROCESS_BASIC_INFORMATION for NtQueryInformationProcess
type processBasicInformation struct {
	ExitStatus                   uintptr
	PebBaseAddress               uintptr
	AffinityMask                 uintptr
	BasePriority                 int32
	_pad                         [4]byte // alignment on x64
	UniqueProcessId              uintptr
	InheritedFromUniqueProcessId uintptr
}

// patchPEBImageBase overwrites PEB.ImageBaseAddress (offset 0x10)
// so that GetModuleHandle(NULL) returns newBase.  This is essential
// for reflectively loaded EXEs: the CRT startup reads this field
// to pass the correct HINSTANCE to WinMain, and all resource APIs
// (FindResource, LoadIcon, LoadMenu, LoadString, …) use it to
// locate resources inside the PE.
//
// Returns the previous ImageBaseAddress so the caller can restore it.
func patchPEBImageBase(newBase uintptr) (oldBase uintptr, ok bool) {
	var pbi processBasicInformation
	var retLen uint32
	r, _, _ := procNtQueryInformationProcess.Call(
		uintptr(^uintptr(0)), // current process pseudo-handle
		0,                    // ProcessBasicInformation
		uintptr(unsafe.Pointer(&pbi)),
		unsafe.Sizeof(pbi),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if r != 0 { // NTSTATUS failure
		return 0, false
	}

	// PEB layout (x64):
	//   +0x000  InheritedAddressSpace
	//   +0x008  Mutant
	//   +0x010  ImageBaseAddress   <--- this is what GetModuleHandle(NULL) reads
	imageBasePtr := (*uintptr)(unsafe.Pointer(pbi.PebBaseAddress + 0x10))
	oldBase = *imageBasePtr
	*imageBasePtr = newBase
	return oldBase, true
}

// restorePEBImageBase puts the original ImageBaseAddress back.
func restorePEBImageBase(oldBase uintptr) {
	var pbi processBasicInformation
	var retLen uint32
	r, _, _ := procNtQueryInformationProcess.Call(
		uintptr(^uintptr(0)),
		0,
		uintptr(unsafe.Pointer(&pbi)),
		unsafe.Sizeof(pbi),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if r != 0 {
		return
	}
	imageBasePtr := (*uintptr)(unsafe.Pointer(pbi.PebBaseAddress + 0x10))
	*imageBasePtr = oldBase
}
