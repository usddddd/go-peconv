// pe_parser — inspect the headers, sections, imports, exports, relocations,
// TLS callbacks, and exception handlers of a PE file.
//
// Usage:
//
//	pe_parser <path_to_pe>
//
// Works on any platform (Linux, macOS, Windows) for static analysis.
package main

import (
	"fmt"
	"os"
	"strings"
	"encoding/binary"

	"github.com/usddddd/go-peconv/peconv"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "Usage: %s <pe_file>\n", os.Args[0])
		os.Exit(1)
	}

	path := os.Args[1]
	buf, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error reading %s: %v\n", path, err)
		os.Exit(1)
	}

	fmt.Printf("=== PE Parser — %s ===\n\n", path)

	// ── Basic properties ────────────────────────────────────────────────────
	is64 := peconv.Is64Bit(buf)
	arch := "PE32 (x86)"
	if is64 {
		arch = "PE32+ (x64)"
	}
	fmt.Printf("[+] Architecture : %s\n", arch)
	fmt.Printf("[+] Image base   : 0x%016X\n", peconv.GetImageBase(buf))
	fmt.Printf("[+] Image size   : 0x%08X (%d bytes)\n", peconv.GetImageSize(buf), peconv.GetImageSize(buf))
	fmt.Printf("[+] Entry point  : RVA 0x%08X\n", peconv.GetEntryPointRVA(buf))
	fmt.Printf("[+] Has relocs   : %v\n", peconv.HasRelocations(buf))
	fmt.Printf("[+] Is .NET      : %v\n", peconv.IsDotNet(buf))

	fh := peconv.GetFileHeader(buf)
	if fh != nil {
		fmt.Printf("[+] Sections     : %d\n", fh.NumberOfSections)
		fmt.Printf("[+] Characteristics: 0x%04X\n", fh.Characteristics)
	}
	fmt.Println()

	// ── Sections ────────────────────────────────────────────────────────────
	fmt.Println("[ Sections ]")
	fmt.Printf("  %-10s  %8s  %8s  %8s  %8s  %s\n",
		"Name", "VirtAddr", "VirtSize", "RawOff", "RawSize", "Characteristics")
	fmt.Println("  " + strings.Repeat("-", 70))

	count := peconv.GetSectionsCount(buf)
	for i := 0; i < count; i++ {
		sh := peconv.GetSectionHeader(buf, i)
		if sh == nil {
			continue
		}
		vsz := peconv.GetVirtualSectionSize(buf, sh, false)
		fmt.Printf("  %-10s  %08X  %08X  %08X  %08X  0x%08X\n",
			peconv.SectionName(sh),
			sh.VirtualAddress,
			vsz,
			sh.PointerToRawData,
			sh.SizeOfRawData,
			sh.Characteristics,
		)
	}
	fmt.Println()

	// ── Exports ─────────────────────────────────────────────────────────────
	names := peconv.GetExportedNames(buf)
	fmt.Printf("[ Exports ] (%d named)\n", len(names))
	for _, n := range names {
		rva := peconv.GetExportedFunc(buf, n, 0)
		fmt.Printf("  %-40s  RVA 0x%08X\n", n, rva)
	}
	if len(names) == 0 {
		fmt.Println("  (none)")
	}
	fmt.Println()

	// ── Imports ─────────────────────────────────────────────────────────────
	fmt.Println("[ Imports ]")
	lastLib := ""
	peconv.WalkImportThunks(buf, func(libName, funcName string, ordinal uint16, thunkRVA uint32) {
		if libName != lastLib {
			fmt.Printf("  %s\n", libName)
			lastLib = libName
		}
		if funcName != "" {
			fmt.Printf("    %-40s  thunk RVA 0x%08X\n", funcName, thunkRVA)
		} else {
			fmt.Printf("    #%-4d                                     thunk RVA 0x%08X\n", ordinal, thunkRVA)
		}
	})
	if lastLib == "" {
		fmt.Println("  (none)")
	}
	fmt.Println()

	// ── Delay-load imports ──────────────────────────────────────────────────
	delayDescs := peconv.DelayImportDescriptors(buf)
	if len(delayDescs) > 0 {
		fmt.Printf("[ Delay-Load Imports ] (%d descriptors)\n", len(delayDescs))
		peconv.WalkDelayImportThunks(buf, func(libName, funcName string, ordinal uint16, thunkRVA uint32) {
			fmt.Printf("  %-20s  %-40s  thunk RVA 0x%08X\n", libName, funcName, thunkRVA)
		})
		fmt.Println()
	}

	// ── Relocations ─────────────────────────────────────────────────────────
	fmt.Println("[ Relocations ]")
	relocCount := 0
	peconv.ProcessRelocationTable(buf, func(b []byte, off int) bool {
		relocCount++
		return true
	})
	fmt.Printf("  %d relocation entries\n", relocCount)
	fmt.Println()

	// ── TLS callbacks ───────────────────────────────────────────────────────
	relocVals := peconv.CollectRelocValues(buf)
	callbacks := peconv.ListTLSCallbacks(buf, relocVals)
	fmt.Printf("[ TLS Callbacks ] (%d)\n", len(callbacks))
	for _, rva := range callbacks {
		fmt.Printf("  RVA 0x%08X\n", rva)
	}
	if len(callbacks) == 0 {
		fmt.Println("  (none)")
	}
	fmt.Println()

	// ── Exception handlers (.pdata) ─────────────────────────────────────────
	if is64 {
		rfs := peconv.ListRuntimeFunctions(buf)
		fmt.Printf("[ Exception Handlers / .pdata ] (%d RUNTIME_FUNCTION entries)\n", len(rfs))
		for i, rf := range rfs {
			if i >= 8 {
				fmt.Printf("  ... (%d more)\n", len(rfs)-8)
				break
			}
			fmt.Printf("  Begin 0x%08X  End 0x%08X  UnwindInfo 0x%08X\n",
				rf.BeginAddress, rf.EndAddress, rf.UnwindInfoAddress)
		}
		if len(rfs) == 0 {
			fmt.Println("  (none)")
		}
		fmt.Println()
	}

	// ── Code caves ──────────────────────────────────────────────────────────
	const minCaveSize = 64
	caves := peconv.FindCaves(buf, minCaveSize, 0x00)
	fmt.Printf("[ Code Caves ] (>= %d bytes of 0x00 padding)\n", minCaveSize)
	for _, c := range caves {
		sh := peconv.GetSectionHeader(buf, c.SectionIndex)
		name := "(unknown)"
		if sh != nil {
			name = peconv.SectionName(sh)
		}
		fmt.Printf("  section %-10s  RVA 0x%08X  size %d bytes\n", name, c.RVA, c.Size)
	}
	if len(caves) == 0 {
		fmt.Println("  (none)")
	}
	fmt.Println()

	// ── Resources ───────────────────────────────────────────────────────────
	rsrcDir := peconv.GetDirectoryEntry(buf, peconv.DirResource)
	if rsrcDir != nil && rsrcDir.VirtualAddress != 0 {
		entries := peconv.ListResourceDirEntries(buf, int(rsrcDir.VirtualAddress))
		fmt.Printf("[ Resources ] (%d top-level entries)\n", len(entries))
		for _, e := range entries {
			kind := "Data"
			if e.IsDir {
				kind = "Dir "
			}
			label := fmt.Sprintf("ID %d", e.ID)
			if e.Name != "" {
				label = e.Name
			}
			fmt.Printf("  [%s]  %-20s  RVA 0x%08X\n", kind, label, e.ChildRVA)
		}
		if len(entries) == 0 {
			fmt.Println("  (none)")
		}
		fmt.Println()
	}

	fmt.Println("[*] Done.")
}
