package peconv

// resource_parser.go — resource directory parsing
// Port of resource_parser.cpp / resource_util.cpp

// ResourceDirEntry describes one entry in an IMAGE_RESOURCE_DIRECTORY.
type ResourceDirEntry struct {
	ID       uint32 // numeric ID, or 0 when Name is set
	Name     string // string name, or "" when ID is set
	IsDir    bool   // true → points to another subdirectory
	ChildRVA uint32 // RVA of child directory or data entry (relative to .rsrc start)
}

// ResourceDataEntry mirrors IMAGE_RESOURCE_DATA_ENTRY.
type ResourceDataEntry struct {
	OffsetToData uint32
	Size         uint32
	CodePage     uint32
}

// rsrcBase returns the VirtualAddress of the resource directory, or -1.
func rsrcBase(buf []byte) int {
	dd := GetDirectoryEntry(buf, DirResource)
	if dd == nil || dd.VirtualAddress == 0 {
		return -1
	}
	return int(dd.VirtualAddress)
}

// ListResourceDirEntries returns all entries of the resource directory at dirRVA.
// Pass rsrcBase(buf) for the top-level directory.
func ListResourceDirEntries(buf []byte, dirRVA int) []ResourceDirEntry {
	base := rsrcBase(buf)
	if base < 0 {
		return nil
	}
	off := base + dirRVA
	// IMAGE_RESOURCE_DIRECTORY is 16 bytes
	if !ValidatePtrBytes(buf, off, 16) {
		return nil
	}
	namedCount := int(le.Uint16(buf[off+12:]))
	idCount := int(le.Uint16(buf[off+14:]))
	total := namedCount + idCount
	entryOff := off + 16
	if !ValidatePtrBytes(buf, entryOff, total*8) {
		return nil
	}

	out := make([]ResourceDirEntry, 0, total)
	for i := 0; i < total; i++ {
		e := entryOff + i*8
		nameID := le.Uint32(buf[e:])
		dataOff := le.Uint32(buf[e+4:])

		var entry ResourceDirEntry
		if nameID&0x80000000 != 0 {
			// string name
			nameRVA := base + int(nameID&0x7FFFFFFF)
			if ValidatePtrBytes(buf, nameRVA, 2) {
				nameLen := int(le.Uint16(buf[nameRVA:]))
				nameBytes := make([]byte, nameLen)
				for j := 0; j < nameLen && nameRVA+2+j*2+1 < len(buf); j++ {
					nameBytes[j] = buf[nameRVA+2+j*2]
				}
				entry.Name = string(nameBytes)
			}
		} else {
			entry.ID = nameID
		}

		if dataOff&0x80000000 != 0 {
			entry.IsDir = true
			entry.ChildRVA = dataOff & 0x7FFFFFFF
		} else {
			entry.IsDir = false
			entry.ChildRVA = dataOff
		}
		out = append(out, entry)
	}
	return out
}

// GetResourceData reads an IMAGE_RESOURCE_DATA_ENTRY at dataEntryRVA (relative
// to .rsrc section start) and returns the data bytes from buf.
func GetResourceData(buf []byte, dataEntryRVA int) ([]byte, bool) {
	base := rsrcBase(buf)
	if base < 0 {
		return nil, false
	}
	entOff := base + dataEntryRVA
	if !ValidatePtrBytes(buf, entOff, 16) {
		return nil, false
	}
	var rde ResourceDataEntry
	rde.OffsetToData = le.Uint32(buf[entOff:])
	rde.Size = le.Uint32(buf[entOff+4:])
	rde.CodePage = le.Uint32(buf[entOff+8:])

	dataOff := int(rde.OffsetToData)
	dataSize := int(rde.Size)
	if !ValidatePtrBytes(buf, dataOff, dataSize) {
		return nil, false
	}
	return buf[dataOff : dataOff+dataSize], true
}
