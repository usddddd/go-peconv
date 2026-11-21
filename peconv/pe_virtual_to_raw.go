package peconv

// pe_virtual_to_raw.go — convert a virtually-mapped PE back to a raw (on-disk) layout
// Port of pe_virtual_to_raw.cpp / pe_virtual_to_raw.h

// SectionsVirtualToRaw copies each section from its virtual position in src
// into dst at its raw (PointerToRawData) position, then copies the PE headers.
// rawSize receives the number of bytes actually used in dst.
func SectionsVirtualToRaw(src, dst []byte) (rawSize int, ok bool) {
	if len(src) == 0 || len(dst) == 0 {
		return 0, false
	}
	fh := GetFileHeader(src)
	if fh == nil {
		return 0, false
	}
	hdrsSize := int(GetSizeOfHeaders(src))
	n := int(fh.NumberOfSections)

	firstRaw := 0
	rawEnd := hdrsSize

	for i := 0; i < n; i++ {
		sh := GetSectionHeader(src, i)
		if sh == nil {
			return 0, false
		}
		rawOff := int(sh.PointerToRawData)
		secSize := int(sh.SizeOfRawData)
		srcOff := int(sh.VirtualAddress)

		end := rawOff + secSize
		if end > rawEnd {
			rawEnd = end
		}

		if srcOff+secSize > len(src) {
			if srcOff >= len(src) {
				continue
			}
			secSize = len(src) - srcOff
		}
		if rawOff+secSize > len(dst) {
			continue // destination too small, skip
		}

		copy(dst[rawOff:rawOff+secSize], src[srcOff:srcOff+secSize])

		if firstRaw == 0 || rawOff < firstRaw {
			firstRaw = rawOff
		}
	}
	if rawEnd > len(src) {
		rawEnd = len(src)
	}

	// copy headers
	if hdrsSize == 0 {
		hdrsSize = firstRaw
	}
	if hdrsSize > len(src) || hdrsSize > len(dst) {
		return 0, false
	}
	copy(dst[:hdrsSize], src[:hdrsSize])
	return rawEnd, true
}

// PeVirtualToRaw converts a virtually-mapped PE image (src) back to raw
// (on-disk) format, relocating it back to its original ImageBase first.
// loadBase is the address at which src is currently mapped (0 = not relocated).
// Returns the raw bytes and true on success.
func PeVirtualToRaw(src []byte, loadBase uint64) ([]byte, bool) {
	dst := make([]byte, len(src))
	work := make([]byte, len(src))
	copy(work, src)

	oldBase := GetImageBase(work)
	// un-apply the load-time relocation so the file on disk matches the original
	if loadBase != 0 && loadBase != oldBase {
		if !RelocateModule(work, oldBase, loadBase) {
			// fall back: just update ImageBase field
			UpdateImageBase(work, loadBase)
		}
	}

	rawSize, ok := SectionsVirtualToRaw(work, dst)
	if !ok {
		return nil, false
	}
	return dst[:rawSize], true
}

// PeRealignRawToVirtual sets PointerToRawData == VirtualAddress for every
// section and sets FileAlignment == SectionAlignment, so the file can be
// memory-mapped without section remapping.  Also un-relocates from loadBase.
func PeRealignRawToVirtual(src []byte, loadBase uint64) []byte {
	out := make([]byte, len(src))
	copy(out, src)

	oldBase := GetImageBase(out)
	if loadBase != 0 && loadBase != oldBase {
		if !RelocateModule(out, oldBase, loadBase) {
			UpdateImageBase(out, loadBase)
		}
	}

	vAlign := GetSectionAlignment(out)
	SetSectionAlignment(out, true, vAlign) // FileAlignment = SectionAlignment

	n := GetSectionsCount(out)
	secOff := sectionsOffset(out)
	if secOff < 0 {
		return nil
	}
	for i := 0; i < n; i++ {
		sh := GetSectionHeader(out, i)
		if sh == nil {
			break
		}
		vs := GetVirtualSectionSize(out, sh, true)
		// patch SizeOfRawData and PointerToRawData in the buffer
		off := secOff + i*ImageSizeofSectionHeader
		le.PutUint32(out[off+16:], vs) // SizeOfRawData at +16
		le.PutUint32(out[off+20:], sh.VirtualAddress) // PointerToRawData at +20
	}
	return out
}
