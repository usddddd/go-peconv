// run_pe — manually load a PE file into memory, resolve its imports, apply
// relocations, and invoke its entry point.  Mirrors the libpeconv "RunPE"
// demo.
//
// # On Windows
//
// The loader uses VirtualAlloc to map the image (PAGE_EXECUTE_READWRITE), so
// you must run as a user that has the SeDebugPrivilege or equivalent.
//
// # On Linux / macOS
//
// The image is mapped into plain Go memory via make().  Import resolution via
// a live Windows DLL is not possible, so you must supply a custom resolver
// (see ExportsMapper) or the binary will be loaded with unresolved imports.
// This mode is primarily useful for static unpacking / dump analysis.
//
// Usage:
//
//	run_pe <payload.exe>              — load with a no-op resolver (analysis mode)
//	run_pe <payload.exe> <base_hex>   — preferred load base (hex, e.g. 0x400000)
package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"strconv"
	"unsafe"

	"runtime"

	"github.com/usddddd/go-peconv/peconv"
)

func printAllExportsByOrdinal(buf []byte) {
	ed := peconv.GetExportDirectory(buf)
	if ed == nil {
		fmt.Println("[!] No export directory found.")
		return
	}

	dllName := ""
	if s, ok := peconv.ReadCString(buf, int(ed.Name)); ok {
		dllName = s
	}
	fmt.Printf("[*] Exports for: %s  (base=%d, funcs=%d, names=%d)\n\n",
		dllName, ed.Base, ed.NumberOfFunctions, ed.NumberOfNames)

	// Build a name lookup: function-index → name
	nameMap := make(map[int]string)
	namesRVA := int(ed.AddressOfNames)
	ordsRVA := int(ed.AddressOfNameOrdinals)
	for i := 0; i < int(ed.NumberOfNames); i++ {
		nOff := namesRVA + i*4
		if !peconv.ValidatePtrBytes(buf, nOff, 4) {
			break
		}
		nameRVA := int(binary.LittleEndian.Uint32(buf[nOff:]))
		name, ok := peconv.ReadCString(buf, nameRVA)
		if !ok {
			continue
		}
		oOff := ordsRVA + i*2
		if !peconv.ValidatePtrBytes(buf, oOff, 2) {
			break
		}
		funcIdx := int(binary.LittleEndian.Uint16(buf[oOff:]))
		nameMap[funcIdx] = name
	}

	// Walk all functions
	funcsRVA := int(ed.AddressOfFunctions)
	for i := 0; i < int(ed.NumberOfFunctions); i++ {
		rvaOff := funcsRVA + i*4
		if !peconv.ValidatePtrBytes(buf, rvaOff, 4) {
			break
		}
		funcRVA := int(binary.LittleEndian.Uint32(buf[rvaOff:]))
		if funcRVA == 0 {
			continue // empty slot
		}
		ordinal := int(ed.Base) + i
		name := nameMap[i]
		if name != "" {
			fmt.Printf("    [%4d]  %-40s  RVA: 0x%08X\n", ordinal, name, funcRVA)
		} else {
			fmt.Printf("    [%4d]  (ordinal-only)                       RVA: 0x%08X\n", ordinal, funcRVA)
		}
	}
}

// Print all exports from a PE buffer (works on any platform)
func printExports(buf []byte) {
	ed := peconv.GetExportDirectory(buf)
	if ed == nil {
		fmt.Println("[!] No export directory found.")
		return
	}

	// Read the DLL name from the export directory
	dllName := ""
	if nameStr, ok := peconv.ReadCString(buf, int(ed.Name)); ok {
		dllName = nameStr
	}

	fmt.Printf("[*] Export Directory for: %s\n", dllName)
	fmt.Printf("    Ordinal Base: %d\n", ed.Base)
	fmt.Printf("    Number of Functions: %d\n", ed.NumberOfFunctions)
	fmt.Printf("    Number of Names:     %d\n", ed.NumberOfNames)
	fmt.Println()

	// Simple approach: just list all named exports
	names := peconv.GetExportedNames(buf)
	for _, name := range names {
		rva := peconv.GetExportedFunc(buf, name, 0)
		fmt.Printf("    %-40s  RVA: 0x%08X\n", name, rva)
	}

	fmt.Printf("\n[*] Total named exports: %d\n", len(names))
}

func IsDLL(buf []byte) bool {
	// Get the FILE_HEADER from the PE
	fh := peconv.GetFileHeader(buf)
	if fh == nil {
		return false
	}
	const IMAGE_FILE_DLL = 0x2000
	return fh.Characteristics&IMAGE_FILE_DLL != 0
}

func IsPE(buf []byte) bool {
	return len(buf) >= 2 && buf[0] == 'M' && buf[1] == 'Z' &&
		peconv.GetFileHeader(buf) != nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "Usage: %s <payload.exe> [preferred_base_hex]\n", os.Args[0])
		os.Exit(1)
	}

	payloadPath := os.Args[1]
	var preferredBase uint64
	if len(os.Args) >= 3 {
		v, err := strconv.ParseUint(os.Args[2], 0, 64)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid base address %q: %v\n", os.Args[2], err)
			os.Exit(1)
		}
		preferredBase = v
	}

	// ── Read raw PE ──────────────────────────────────────────────────────────
	raw, err := os.ReadFile(payloadPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error reading payload: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("[*] Payload         : %s (%d bytes)\n", payloadPath, len(raw))
	fmt.Printf("[*] Architecture    : ")
	if peconv.Is64Bit(raw) {
		fmt.Println("PE32+ (x64)")
	} else {
		fmt.Println("PE32 (x86)")
	}
	fmt.Printf("[*] Preferred base  : 0x%016X\n", peconv.GetImageBase(raw))
	fmt.Printf("[*] Entry point RVA : 0x%08X\n", peconv.GetEntryPointRVA(raw))
	fmt.Printf("[*] Has relocations : %v\n", peconv.HasRelocations(raw))

	// ── Build import resolver ────────────────────────────────────────────────
	// On Windows we use LoadLibrary + GetProcAddress directly for live execution.
	// On other platforms we fall back to the ExportsMapper for static analysis.
	var resolver peconv.FunctionResolver
	if loadedDLLBase("kernel32.dll") != 0 {
		// Live Windows — resolve imports via the real Windows loader
		resolver = resolveImport
	} else {
		// Static analysis mode — use the exports mapper
		mapper := peconv.NewExportsMapper()
		mapper.AddModule(raw)
		baseFor := func(dllName string) uint64 {
			return loadedDLLBase(dllName)
		}
		resolver = mapper.AsFunctionResolver(baseFor)
	}

	// ── Map and load ─────────────────────────────────────────────────────────
	// Activate target PE's manifest so comctl32 v6 loads (not v5)
	hCtx, cookie, ctxOk := activatePEManifest(os.Args[1])
	if ctxOk {
		defer deactivatePEManifest(hCtx, cookie)
	}
	fmt.Println("\n[*] Mapping PE into memory …")
	mapped := peconv.LoadPEFromBytes(raw, preferredBase, resolver)
	if mapped == nil {
		fmt.Fprintln(os.Stderr, "[-] LoadPEFromBytes failed — aborting")
		os.Exit(1)
	}

	// check if linux/osx (e.g. skipping exec) and only then defer free, otherwise skip on windows to avoid race cond
	if runtime.GOOS == "windows" {
		// Windows path
		fmt.Printf("[*] Execution enabled, PE should manage its own memory")
	} else {
		// Linux / macOS / everything else
		fmt.Printf("[*] Execution skipped, will free memory after mapping image")
		defer peconv.FreePeBuffer(mapped) // consider freeing only if we skip execution
	}

	loadedBase := uint64(uintptr(unsafe.Pointer(&mapped[0])))
	peLoadedBase = loadedBase
	fmt.Printf("[+] Mapped at base  : 0x%016X\n", loadedBase)
	fmt.Printf("[+] Mapped size     : 0x%08X (%d bytes)\n", len(mapped), len(mapped))

	// ── Report import resolution ─────────────────────────────────────────────
	fmt.Println("\n[*] Resolved imports:")
	resolved, unresolved := 0, 0
	peconv.WalkImportThunks(mapped, func(libName, funcName string, ordinal uint16, thunkRVA uint32) {
		if thunkRVA+8 > uint32(len(mapped)) {
			unresolved++
			return
		}
		// A thunk of zero means unresolved.
		var slot uint64
		if peconv.Is64Bit(mapped) {
			if int(thunkRVA)+8 <= len(mapped) {
				b := mapped[thunkRVA : thunkRVA+8]
				slot = uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
					uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
			}
		} else {
			if int(thunkRVA)+4 <= len(mapped) {
				b := mapped[thunkRVA : thunkRVA+4]
				slot = uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24
			}
		}
		label := funcName
		if label == "" {
			label = fmt.Sprintf("#%d", ordinal)
		}
		if slot != 0 {
			fmt.Printf("    %-20s  %-40s  → 0x%016X\n", libName, label, slot)
			resolved++
		} else {
			fmt.Printf("    %-20s  %-40s  → (unresolved)\n", libName, label)
			unresolved++
		}
	})
	fmt.Printf("[+] %d resolved, %d unresolved\n", resolved, unresolved)

	// ── DLL exports ────────────────────────────────────────────────────────
	if IsDLL(mapped) {
		fmt.Printf("[*] Discovering exports for DLL\n")
		printExports(mapped)
	} else {
		fmt.Printf("[*] No exports for PE file\n")
	}

	// ── TLS callbacks ────────────────────────────────────────────────────────
	relocVals := peconv.CollectRelocValues(mapped)
	callbacks := peconv.ListTLSCallbacks(mapped, relocVals)
	if len(callbacks) > 0 {
		fmt.Printf("\n[*] %d TLS callback(s) found (RVAs):\n", len(callbacks))
		for _, rva := range callbacks {
			fmt.Printf("    0x%08X\n", rva)
		}
		fmt.Println("[!] TLS callbacks noted — invoke manually if executing on Windows.")
	}

	// ── Register x64 exception handlers (.pdata) ──────────────────
	//
	// Without this, the CRT entry point's __try/__except frame can't
	// unwind and the first internal exception jumps to 0xFFFFFFFFFFFFFFFF.
	{
		lfanew := binary.LittleEndian.Uint32(mapped[0x3C:0x40])
		optStart := lfanew + 24 // skip PE sig (4) + COFF header (20)

		// PE32+ DataDirectory[3] = IMAGE_DIRECTORY_ENTRY_EXCEPTION
		excOff := optStart + 112 + 3*8 // 112 = fixed optional header size for PE32+
		excRVA := binary.LittleEndian.Uint32(mapped[excOff : excOff+4])
		excSize := binary.LittleEndian.Uint32(mapped[excOff+4 : excOff+8])

		if excRVA != 0 && excSize != 0 {
			entryCount := excSize / 12 // sizeof(RUNTIME_FUNCTION) = 12
			base := uintptr(unsafe.Pointer(&mapped[0]))
			pdata := base + uintptr(excRVA)
			if registerExceptionHandlers(pdata, entryCount, base) {
				fmt.Printf("[+] Registered %d exception handlers (.pdata)\n", entryCount)
			} else {
				fmt.Println("[-] Failed to register exception handlers")
			}
		}
	}

	// Flush instruction cache for the mapped region
	flushICache(uintptr(unsafe.Pointer(&mapped[0])), uintptr(len(mapped)))
	// ── Entry point ──────────────────────────────────────────────────────────
	epRVA := peconv.GetEntryPointRVA(mapped)
	if epRVA == 0 {
		fmt.Println("\n[-] No entry point; nothing to execute.")
		printDumpPrompt(mapped, loadedBase)
		return
	}

	epVA := loadedBase + uint64(epRVA)
	fmt.Printf("\n[+] Entry point VA  : 0x%016X\n", epVA)

	ep := peconv.GetEntryPoint(mapped)
	if ep == nil {
		fmt.Println("[-] Could not resolve entry point slice — cannot execute.")
		printDumpPrompt(mapped, loadedBase)
		return
	}

	if unresolved > 0 {
		fmt.Printf("\n[!] %d unresolved imports — skipping execution (analysis mode).\n", unresolved)
		printDumpPrompt(mapped, loadedBase)
		return
	}

	// ── Execute (Windows only in practice) ───────────────────────────────────
	// On non-Windows builds AllocPeBuffer maps with make(), which is not
	// executable.  Gate actual execution behind a build-time check.
	executePayload(ep, epVA)
}

// printDumpPrompt offers to dump the mapped image for offline analysis.
func printDumpPrompt(mapped []byte, loadBase uint64) {
	dumpPath := "payload_dump.bin"
	fmt.Printf("\n[*] Dumping mapped image to %s …\n", dumpPath)
	written, err := peconv.DumpPE(dumpPath, mapped, loadBase)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[-] Dump failed: %v\n", err)
		return
	}
	fmt.Printf("[+] Wrote %d bytes to %s\n", written, dumpPath)
}

// executePayload is defined per-platform in execute_windows.go /
// execute_other.go so the build stays clean on non-Windows hosts.
// The function pointer cast is only safe after VirtualAlloc(PAGE_EXECUTE_READWRITE).
var _ = unsafe.Pointer(nil) // keep unsafe import available for platform files
