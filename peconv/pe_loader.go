package peconv

// pe_loader.go — high-level PE loading helpers
// Port of pe_loader.cpp / pe_loader.h

import "os"

// LoadPEFromBytes is the high-level loader: takes raw PE bytes, maps them to
// virtual format, applies relocations to newBase, and fills imports using
// resolver.  Returns the mapped image slice or nil on failure.
//
// newBase = 0 means "keep the original ImageBase from the headers".
func LoadPEFromBytes(raw []byte, newBase uint64, resolver FunctionResolver) []byte {
	mapped, _ := PeRawToVirtual(raw)
	if mapped == nil {
		return nil
	}
	if newBase == 0 {
		newBase = GetImageBase(mapped)
	}
	origBase := GetImageBase(mapped)
	if newBase != origBase {
		if !RelocateModule(mapped, newBase, origBase) {
			// Relocation failed; update ImageBase field as a fallback
			UpdateImageBase(mapped, newBase)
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
