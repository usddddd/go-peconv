package peconv

// exports_mapper.go — multi-module export lookup table
// Port of exports_mapper.cpp / exports_mapper.h

// ExportsMapper maps (DLL short-name, func-name) → resolved address.
// It is populated by calling AddModule with each in-memory DLL image.
type ExportsMapper struct {
	// modules: short dll name → module bytes
	modules map[string][]byte
	// cache: (dll, func) → offset within that module's buf
	cache map[string]map[string]int
}

// NewExportsMapper creates an empty ExportsMapper.
func NewExportsMapper() *ExportsMapper {
	return &ExportsMapper{
		modules: make(map[string][]byte),
		cache:   make(map[string]map[string]int),
	}
}

// AddModule registers a module buffer under its export DLL name.
// If the module has no export directory it is silently ignored.
func (m *ExportsMapper) AddModule(buf []byte) {
	ed := GetExportDirectory(buf)
	if ed == nil {
		return
	}
	nameOff := int(ed.Name)
	dllName, ok := ReadCString(buf, nameOff)
	if !ok {
		return
	}
	short := GetDLLShortname(dllName)
	m.modules[short] = buf
}

// Resolve looks up libName!funcName (or ordinal) in the registered modules.
// Returns the byte offset within the module's buffer, or -1.
func (m *ExportsMapper) Resolve(libName, funcName string, ordinal uint16) int {
	short := GetDLLShortname(libName)
	buf, ok := m.modules[short]
	if !ok {
		return -1
	}
	return GetExportedFunc(buf, funcName, ordinal)
}

// AsFunctionResolver returns a FunctionResolver closure backed by this mapper.
// The resolved "address" is the byte offset within the module buffer — callers
// running on Windows would typically add the module's load address; for static
// analysis the offset itself is useful.
func (m *ExportsMapper) AsFunctionResolver(baseFor func(dllShort string) uint64) FunctionResolver {
	return func(libName, funcName string, ordinal uint16) uint64 {
		short := GetDLLShortname(libName)
		off := m.Resolve(libName, funcName, ordinal)
		if off < 0 {
			return 0
		}
		base := uint64(0)
		if baseFor != nil {
			base = baseFor(short)
		}
		return base + uint64(off)
	}
}
