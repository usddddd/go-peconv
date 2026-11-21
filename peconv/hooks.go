package peconv

// hooks.go — IAT hooking and function-patch utilities
// Port of hooks.cpp / hooks.h

// PatchBackup stores the original bytes at a patched address so the patch can
// be undone.
type PatchBackup struct {
	RVA      uint32 // RVA of the patched location within the module
	Original []byte // copy of the bytes that were overwritten
}

// HookingFuncResolver wraps a base resolver, intercepting calls for specific
// (DLL, func) pairs and returning a user-supplied replacement instead.
type HookingFuncResolver struct {
	base  FunctionResolver
	hooks map[string]map[string]uint64 // dll → funcName → replacement
}

// NewHookingFuncResolver creates a new resolver layered on top of base.
func NewHookingFuncResolver(base FunctionResolver) *HookingFuncResolver {
	return &HookingFuncResolver{
		base:  base,
		hooks: make(map[string]map[string]uint64),
	}
}

// AddHook registers a replacement address for (dllShortName, funcName).
// dllShortName should be lower-cased and without extension (e.g. "kernel32").
func (h *HookingFuncResolver) AddHook(dll, funcName string, addr uint64) {
	dll = GetDLLShortname(dll)
	if h.hooks[dll] == nil {
		h.hooks[dll] = make(map[string]uint64)
	}
	h.hooks[dll][funcName] = addr
}

// Resolve implements FunctionResolver.
func (h *HookingFuncResolver) Resolve(libName, funcName string, ordinal uint16) uint64 {
	short := GetDLLShortname(libName)
	if m, ok := h.hooks[short]; ok {
		if addr, ok := m[funcName]; ok {
			return addr
		}
	}
	if h.base != nil {
		return h.base(libName, funcName, ordinal)
	}
	return 0
}

// PatchIATEntry overwrites the IAT slot at thunkRVA in buf with newAddr.
// Returns a PatchBackup that can be passed to RestoreIATEntry to undo the patch.
func PatchIATEntry(buf []byte, thunkRVA uint32, newAddr uint64) (PatchBackup, bool) {
	is64 := Is64Bit(buf)
	off := int(thunkRVA)
	size := 4
	if is64 {
		size = 8
	}
	if !ValidatePtrBytes(buf, off, size) {
		return PatchBackup{}, false
	}
	bk := PatchBackup{RVA: thunkRVA, Original: make([]byte, size)}
	copy(bk.Original, buf[off:off+size])
	if is64 {
		le.PutUint64(buf[off:], newAddr)
	} else {
		le.PutUint32(buf[off:], uint32(newAddr))
	}
	return bk, true
}

// RestoreIATEntry reverses a previous PatchIATEntry call.
func RestoreIATEntry(buf []byte, bk PatchBackup) bool {
	off := int(bk.RVA)
	if !ValidatePtrBytes(buf, off, len(bk.Original)) {
		return false
	}
	copy(buf[off:], bk.Original)
	return true
}

// PatchFunction overwrites arbitrary bytes at rva in buf with patch bytes.
func PatchFunction(buf []byte, rva uint32, patch []byte) (PatchBackup, bool) {
	off := int(rva)
	if !ValidatePtrBytes(buf, off, len(patch)) {
		return PatchBackup{}, false
	}
	bk := PatchBackup{RVA: rva, Original: make([]byte, len(patch))}
	copy(bk.Original, buf[off:])
	copy(buf[off:], patch)
	return bk, true
}

// RestoreFunction reverses a previous PatchFunction call.
func RestoreFunction(buf []byte, bk PatchBackup) bool {
	off := int(bk.RVA)
	if !ValidatePtrBytes(buf, off, len(bk.Original)) {
		return false
	}
	copy(buf[off:], bk.Original)
	return true
}
