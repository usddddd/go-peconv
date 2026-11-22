//go:build windows

package main

import (
	"fmt"
	"syscall"
	"unsafe"
)

var procGetProcAddress = syscall.NewLazyDLL("kernel32.dll").NewProc("GetProcAddress")
var procRtlAddFunctionTable = syscall.NewLazyDLL("ntdll.dll").NewProc("RtlAddFunctionTable")
var procFlushInstructionCache = syscall.NewLazyDLL("kernel32.dll").NewProc("FlushInstructionCache")
var procNtQueryInformationProcess = syscall.NewLazyDLL("ntdll.dll").NewProc("NtQueryInformationProcess")

// Activation context APIs — needed to load side-by-side DLLs (e.g. comctl32 v6)
var procCreateActCtxW = syscall.NewLazyDLL("kernel32.dll").NewProc("CreateActCtxW")
var procActivateActCtx = syscall.NewLazyDLL("kernel32.dll").NewProc("ActivateActCtx")
var procDeactivateActCtx = syscall.NewLazyDLL("kernel32.dll").NewProc("DeactivateActCtx")
var procReleaseActCtx = syscall.NewLazyDLL("kernel32.dll").NewProc("ReleaseActCtx")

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

// ---------------------------------------------------------------------------
// LDR_DATA_TABLE_ENTRY patching
// ---------------------------------------------------------------------------
//
// On modern Windows 10/11, FindResourceExW (and many other APIs that take
// an HMODULE) validates the handle against the PEB's loader data tables.
// LdrpFindLoadedDllByHandle walks InLoadOrderModuleList, comparing each
// entry's DllBase against the HMODULE.  If the mapped PE isn't registered,
// every resource lookup silently returns NULL.
//
// Rather than creating a brand-new LDR_DATA_TABLE_ENTRY (which would also
// need insertion into the hash table and the RB tree on newer builds), we
// hijack the EXE's own entry — the first node in InLoadOrderModuleList.
// It's already wired into every internal index.  We patch DllBase,
// EntryPoint, and SizeOfImage to point at our mapped PE, then restore
// them after execution.

var (
	ldrEntryAddr       uintptr // address of the patched LDR_DATA_TABLE_ENTRY
	ldrOrigDllBase     uintptr
	ldrOrigEntryPoint  uintptr
	ldrOrigSizeOfImage uint32
)

// patchLoaderEntry finds the EXE's LDR_DATA_TABLE_ENTRY by matching
// DllBase == origBase (the value PEB.ImageBaseAddress had before our
// patchPEBImageBase call), then overwrites DllBase / EntryPoint /
// SizeOfImage with the mapped PE's values.
func patchLoaderEntry(origBase, newBase, newEP uintptr, newSize uint32) bool {
	var pbi processBasicInformation
	var retLen uint32
	r, _, _ := procNtQueryInformationProcess.Call(
		uintptr(^uintptr(0)), 0,
		uintptr(unsafe.Pointer(&pbi)),
		unsafe.Sizeof(pbi),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if r != 0 {
		return false
	}

	// PEB->Ldr at PEB+0x18
	ldr := *(*uintptr)(unsafe.Pointer(pbi.PebBaseAddress + 0x18))

	// InLoadOrderModuleList head is at PEB_LDR_DATA+0x10
	listHead := ldr + 0x10
	headFlink := *(*uintptr)(unsafe.Pointer(listHead)) // first entry

	entry := headFlink
	for entry != listHead {
		// LDR_DATA_TABLE_ENTRY layout (x64):
		//   +0x00  InLoadOrderLinks     (LIST_ENTRY, 16 bytes)
		//   +0x10  InMemoryOrderLinks   (LIST_ENTRY, 16 bytes)
		//   +0x20  InInitOrderLinks     (LIST_ENTRY, 16 bytes)
		//   +0x30  DllBase              (8 bytes)
		//   +0x38  EntryPoint           (8 bytes)
		//   +0x40  SizeOfImage          (4 bytes)
		dllBase := *(*uintptr)(unsafe.Pointer(entry + 0x30))
		if dllBase == origBase {
			ldrEntryAddr = entry
			ldrOrigDllBase = dllBase
			ldrOrigEntryPoint = *(*uintptr)(unsafe.Pointer(entry + 0x38))
			ldrOrigSizeOfImage = *(*uint32)(unsafe.Pointer(entry + 0x40))

			*(*uintptr)(unsafe.Pointer(entry + 0x30)) = newBase
			*(*uintptr)(unsafe.Pointer(entry + 0x38)) = newEP
			*(*uint32)(unsafe.Pointer(entry + 0x40)) = newSize
			return true
		}
		entry = *(*uintptr)(unsafe.Pointer(entry)) // Flink
	}
	return false
}

// restoreLoaderEntry puts back the original DllBase / EntryPoint / SizeOfImage.
func restoreLoaderEntry() {
	if ldrEntryAddr == 0 {
		return
	}
	*(*uintptr)(unsafe.Pointer(ldrEntryAddr + 0x30)) = ldrOrigDllBase
	*(*uintptr)(unsafe.Pointer(ldrEntryAddr + 0x38)) = ldrOrigEntryPoint
	*(*uint32)(unsafe.Pointer(ldrEntryAddr + 0x40)) = ldrOrigSizeOfImage
	ldrEntryAddr = 0
}

// ---------------------------------------------------------------------------
// Activation Context — side-by-side DLL loading
// ---------------------------------------------------------------------------
//
// Many Windows EXEs ship with a manifest (embedded as RT_MANIFEST resource
// ID 1) that requests specific versions of system DLLs.  Most importantly,
// notepad.exe (and virtually every modern GUI app) requests comctl32.dll v6
// via its manifest.  Without an active activation context, LoadLibrary
// returns comctl32 v5 — the ancient version that lacks ordinals #345
// (InitMUILanguage) and #381 (SetWindowSubclass), among others.
//
// activatePEManifest creates an activation context from the target PE file's
// embedded manifest and pushes it onto the thread's activation context stack.
// This MUST be called before import resolution (before LoadPEFromBytes /
// FillImports) so that LoadLibrary("COMCTL32.dll") returns v6.

// ACTCTXW structure layout on x64 (56 bytes / 0x38)
type actctxW struct {
	cbSize                 uint32  // +0x00
	dwFlags                uint32  // +0x04
	lpSource               uintptr // +0x08  *uint16 (LPCWSTR)
	wProcessorArchitecture uint16  // +0x10
	wLangId                uint16  // +0x12
	// 4 bytes implicit padding        +0x14
	lpAssemblyDirectory uintptr // +0x18  *uint16
	lpResourceName      uintptr // +0x20  *uint16 / MAKEINTRESOURCE
	lpApplicationName   uintptr // +0x28  *uint16
	hModule             uintptr // +0x30
}

const actctxFlagResourceNameValid = 0x00000008

// activateDLLManifest creates an activation context from pePath's embedded
// manifest (resource ID 3) and activates it on the current thread.
// Returns the context handle and cookie needed for deactivation.
// func activateDLLManifest(dllPath string) (hActCtx, cookie uintptr, ok bool) {
// 	// uses ID 2 (DLL default)
// 	return activateManifest(dllPath, 2)
// }

// activatePEManifest creates an activation context from pePath's embedded
// manifest (resource ID 1) and activates it on the current thread.
// Returns the context handle and cookie needed for deactivation.
func activatePEManifest(pePath string) (hActCtx, cookie uintptr, ok bool) {

	return activateManifest(pePath, 1)
}

func activateManifest(pePath string, resId int) (hActCtx, cookie uintptr, ok bool) {
	sourceUTF16, err := syscall.UTF16PtrFromString(pePath)
	if err != nil {
		fmt.Printf("[-] activatePEManifest: bad path: %v\n", err)
		return 0, 0, false
	}

	var ctx actctxW
	ctx.cbSize = uint32(unsafe.Sizeof(ctx))
	ctx.dwFlags = actctxFlagResourceNameValid
	ctx.lpSource = uintptr(unsafe.Pointer(sourceUTF16))
	ctx.lpResourceName = uintptr(resId) // MAKEINTRESOURCE(1) — standard manifest ID

	h, _, lastErr := procCreateActCtxW.Call(uintptr(unsafe.Pointer(&ctx)))
	invalidHandle := ^uintptr(0) // INVALID_HANDLE_VALUE
	if h == invalidHandle {
		fmt.Printf("[-] CreateActCtxW failed: %v\n", lastErr)
		return 0, 0, false
	}
	fmt.Printf("[+] CreateActCtxW succeeded (handle=0x%X)\n", h)

	var ck uintptr
	r, _, lastErr := procActivateActCtx.Call(h, uintptr(unsafe.Pointer(&ck)))
	if r == 0 {
		fmt.Printf("[-] ActivateActCtx failed: %v\n", lastErr)
		procReleaseActCtx.Call(h)
		return 0, 0, false
	}
	fmt.Printf("[+] ActivateActCtx succeeded (cookie=0x%X)\n", ck)

	return h, ck, true
}

// deactivatePEManifest reverses activatePEManifest — deactivates and
// releases the activation context.
func deactivatePEManifest(hActCtx, cookie uintptr) {
	procDeactivateActCtx.Call(0, cookie)
	procReleaseActCtx.Call(hActCtx)
	fmt.Println("[+] Deactivated PE manifest context")
}
