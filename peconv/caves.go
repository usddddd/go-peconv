package peconv

// caves.go — code-cave finder (port of caves.cpp / caves.h)

// Cave describes a contiguous run of padding bytes within a PE section.
type Cave struct {
	SectionIndex int
	RVA          uint32
	Size         int
}

// FindCaves scans all sections in buf for runs of at least minSize identical
// padding bytes.  pad is typically 0x00 or 0xCC (INT 3).
func FindCaves(buf []byte, minSize int, pad byte) []Cave {
	var out []Cave
	n := GetSectionsCount(buf)
	for i := 0; i < n; i++ {
		sh := GetSectionHeader(buf, i)
		if sh == nil {
			break
		}
		secOff := int(sh.VirtualAddress)
		secSize := int(sh.VirtualSize)
		if secSize == 0 {
			secSize = int(sh.SizeOfRawData)
		}
		if !ValidatePtrBytes(buf, secOff, secSize) {
			continue
		}
		// scan for runs of pad
		start := -1
		for j := 0; j < secSize; j++ {
			b := buf[secOff+j]
			if b == pad {
				if start < 0 {
					start = j
				}
			} else {
				if start >= 0 {
					length := j - start
					if length >= minSize {
						out = append(out, Cave{
							SectionIndex: i,
							RVA:          sh.VirtualAddress + uint32(start),
							Size:         length,
						})
					}
					start = -1
				}
			}
		}
		// flush trailing run
		if start >= 0 {
			length := secSize - start
			if length >= minSize {
				out = append(out, Cave{
					SectionIndex: i,
					RVA:          sh.VirtualAddress + uint32(start),
					Size:         length,
				})
			}
		}
	}
	return out
}
