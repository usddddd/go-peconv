//go:build !windows

package main

func loadedDLLBase(dllName string) uint64 {
	return 0
}

func resolveImport(libName, funcName string, ordinal uint16) uint64 {
	return 0
}
