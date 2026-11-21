/*
Package peconv is a pure-Go port of hasherezade's libpeconv C++ library
(https://github.com/hasherezade/libpeconv).

It provides PE (Portable Executable) parsing, mapping, and manipulation
utilities without CGo.  All functions that operate on PE images accept a
[]byte slice representing the image in either raw (on-disk) or virtual
(in-memory mapped) format.

# Package layout

	buffer_util.go      – bounds-checking helpers (ValidatePtr, ReadCString, …)
	util.go             – alignment, case-folding, and string helpers
	types.go            – Go struct mirrors for all PE format structures
	pe_hdrs_helper.go   – core PE header parsing (Is64Bit, GetImageSize, …)
	pe_raw_to_virtual.go– raw → virtual mapping (SectionsRawToVirtual, PeRawToVirtual)
	pe_virtual_to_raw.go– virtual → raw (PeVirtualToRaw, PeRealignRawToVirtual)
	relocate.go         – base relocation processing (RelocateModule, …)
	exports_lookup.go   – export directory search (GetExportedFunc, …)
	exports_mapper.go   – multi-module export map (ExportsMapper)
	imports_loader.go   – import table parsing and filling (FillImports, …)
	fix_imports.go      – import reconstruction helpers
	delayed_imports_loader.go – delay-load import support
	tls_parser.go       – TLS directory parsing (ListTLSCallbacks)
	exceptions_parser.go– .pdata parsing (ListRuntimeFunctions)
	resource_parser.go  – resource directory parsing
	hooks.go            – IAT hooking and function-patch utilities
	caves.go            – code-cave finder (FindCaves)
	pe_loader.go        – high-level PE loading (LoadPEFromBytes, LoadPEFromFile)
	pe_dumper.go        – PE dumping to disk (DumpPE)
	find_base.go        – locating a PE base in a memory region (FindPEBase)
	alloc_windows.go    – Windows VirtualAlloc / VirtualFree wrappers
	alloc_other.go      – non-Windows fallback (plain make)

# Quick start

	raw, _ := os.ReadFile("notepad.exe")

	// Map to virtual layout
	mapped, size := peconv.PeRawToVirtual(raw)
	fmt.Printf("mapped %d bytes, Is64=%v, EP RVA=0x%x\n",
	    size, peconv.Is64Bit(mapped), peconv.GetEntryPointRVA(mapped))

	// List exports
	for _, name := range peconv.GetExportedNames(mapped) {
	    fmt.Println(name)
	}

	// Fill imports with a custom resolver (Windows)
	peconv.FillImports(mapped, func(lib, fn string, ord uint16) uint64 {
	    // load lib, resolve fn …
	    return 0
	})

	// Dump back to raw format
	peconv.DumpPE("notepad_dump.exe", mapped, 0)
*/
package peconv
