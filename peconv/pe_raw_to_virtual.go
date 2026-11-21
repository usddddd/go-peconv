package peconv

// pe_raw_to_virtual.go — map raw PE bytes into a virtual (section-expanded) layout
// Port of pe_raw_to_virtual.cpp / pe_raw_to_virtual.h

// SectionsRawToVirtual copies each section from its raw (PointerToRawData)
// position in src into dst at its virtual (VirtualAddress) position, then
// copies the PE headers.  dst must be pre-allocated with at least SizeOfImage
// bytes.
func SectionsRawToVirtual(src, dst []byte) bool {
	if len(src) == 0 || len(dst) == 0 {
		return false
	}
	fh := GetFileHeader(src)
	if fh == nil {
		return false
	}
	hdrsSize := int(GetSizeOfHeaders(src))
	n := int(fh.NumberOfSections)

	firstRaw := 0
	for i := 0; i < n; i++ {
		sh := GetSectionHeader(src, i)
		if sh == nil {
			return false
		}
		if sh.PointerToRawData == 0 || sh.SizeOfRawData == 0 {
			continue // skip BSS-style sections
		}

		rawOff := int(sh.PointerToRawData)
		secSize := int(sh.SizeOfRawData)
		dstOff := int(sh.VirtualAddress)

		// clip to available dst space
		if dstOff >= len(dst) {
			continue
		}
		avail := len(dst) - dstOff
		if secSize > avail {
			secSize = avail
		}
		// validate source bounds
		if rawOff+secSize > len(src) {
			if rawOff >= len(src) {
				continue // entirely out of range; skip
			}
			secSize = len(src) - rawOff
		}

		copy(dst[dstOff:dstOff+secSize], src[rawOff:rawOff+secSize])

		if firstRaw == 0 || rawOff < firstRaw {
			firstRaw = rawOff
		}
	}

	// copy headers
	if hdrsSize == 0 || hdrsSize > len(src) {
		hdrsSize = firstRaw
		if hdrsSize == 0 {
			hdrsSize = PageSize
		}
		if hdrsSize > len(src) {
			hdrsSize = len(src)
		}
	}
	if hdrsSize > len(dst) {
		return false
	}
	copy(dst[:hdrsSize], src[:hdrsSize])
	return true
}

// PeRawToVirtual allocates a new slice of SizeOfImage bytes, copies all
// sections into their virtual positions, and returns the slice together with
// its size.  Returns nil on failure.
//
// Note: unlike the C++ version this does NOT call VirtualAlloc — it uses a
// plain Go make().  Use AllocPeBuffer (Windows-only) if you need executable
// memory.
func PeRawToVirtual(src []byte) ([]byte, int) {
	imgSize := int(GetImageSize(src))
	if imgSize == 0 {
		return nil, 0
	}
	imgSize = int(RoundUpToUnit(uint32(imgSize), PageSize))

	dst := make([]byte, imgSize)
	if !SectionsRawToVirtual(src, dst) {
		return nil, 0
	}
	return dst, imgSize
}
