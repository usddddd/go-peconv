package peconv

// pe_loader.go — high-level PE loading helpers
// Port of pe_loader.cpp / pe_loader.h

import (
	"os"
	"unsafe"
)

// LoadPEFromBytes is the high-level loader: takes raw PE bytes, maps them to
// virtual format, applies relocations, and fills imports using resolver.
// Returns the mapped image slice or nil on failure.
//
// newBase = 0 means "try the PE's preferred ImageBase; if the allocation lands
// elsewhere, apply relocations automatically."  A non-zero newBase requests a
// specific load address (relocations are applied if needed).
func LoadPEFromBytes(raw []byte, newBase uint64, resolver FunctionResolver) []byte {
	// Determine preferred base from the raw PE headers.
	preferredBase := GetImageBase(raw)
	if newBase == 0 {
		newBase = preferredBase
	}

	// Try to allocate at the requested base; PeRawToVirtualEx will fall
	// back to any available address if that fails.
	mapped, _ := PeRawToVirtualEx(raw, uintptr(newBase))
	if mapped == nil {
		return nil
	}

	// The actual mapped address may differ from both the preferred base
	// and the requested newBase.  Use it for relocations.
	actualBase := uint64(uintptr(unsafe.Pointer(&mapped[0])))
	origBase := GetImageBase(mapped) // == preferredBase (copied from raw headers)

	if actualBase != origBase {
		if !RelocateModule(mapped, actualBase, origBase) {
			// Relocation failed; update ImageBase as a fallback
			UpdateImageBase(mapped, actualBase)
		} else {
			// Relocations applied — update the header to match
			UpdateImageBase(mapped, actualBase)
		}
	}

	if resolver != nil {
		FillImports(mapped, resolver)
	}
	return mapped
}

// LoadPEFromFile reads a PE file from disk, then calls LoadPEFromBytes.
func LoadPEFromFile(path string, newBase uint64, resolver FunctionResolver) []byte {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return LoadPEFromBytes(raw, newBase, resolver)
}

// MapPEFromFile reads a PE file and maps it to virtual format without applying
// relocations or filling imports.  Useful for static analysis.
func MapPEFromFile(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	mapped, _ := PeRawToVirtual(raw)
	if mapped == nil {
		return nil, os.ErrInvalid
	}
	return mapped, nil
}

// GetEntryPoint returns a byte-slice view of the entry-point code inside
// mapped.  Returns nil when the entry point RVA is 0 or out of range.
func GetEntryPoint(mapped []byte) []byte {
	rva := GetEntryPointRVA(mapped)
	if rva == 0 || int(rva) >= len(mapped) {
		return nil
	}
	return mapped[rva:]
}
