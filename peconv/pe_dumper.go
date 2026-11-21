package peconv

// pe_dumper.go — write a PE image back to disk
// Port of pe_dumper.cpp / pe_dumper.h

import "os"

// DumpPE writes the PE image in buf to path in raw (on-disk) format.
// loadBase is the address at which the image was mapped (0 = not relocated).
// Returns the number of bytes written, or an error.
func DumpPE(path string, buf []byte, loadBase uint64) (int, error) {
	raw, ok := PeVirtualToRaw(buf, loadBase)
	if !ok {
		return 0, os.ErrInvalid
	}
	return len(raw), os.WriteFile(path, raw, 0644)
}

// DumpPERaw writes raw (on-disk format) PE bytes to path without
// any virtual-to-raw conversion.
func DumpPERaw(path string, buf []byte) error {
	return os.WriteFile(path, buf, 0644)
}
