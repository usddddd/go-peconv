package peconv

// find_base.go — locate a PE base address in a memory region
// Port of find_base.cpp / find_base.h

// FindPEBase scans mem for a valid MZ header followed by a valid PE signature.
// step controls the granularity of the search (typically PageSize or 1).
// Returns the byte offset within mem, or -1 if not found.
func FindPEBase(mem []byte, step int) int {
	if step < 1 {
		step = 1
	}
	for off := 0; off+0x40 <= len(mem); off += step {
		if GetNTHdrsOffset(mem[off:]) >= 0 {
			return off
		}
	}
	return -1
}

// FindPEBaseAligned is FindPEBase with step = PageSize.
func FindPEBaseAligned(mem []byte) int {
	return FindPEBase(mem, PageSize)
}
