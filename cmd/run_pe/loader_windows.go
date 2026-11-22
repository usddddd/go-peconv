//go:build windows

package main

import "syscall"

var procGetProcAddress = syscall.NewLazyDLL("kernel32.dll").NewProc("GetProcAddress")

func loadedDLLBase(dllName string) uint64 {
	dll, err := syscall.LoadDLL(dllName)
	if err != nil {
		return 0
	}
	return uint64(dll.Handle)
}

// resolveImport uses LoadLibrary + GetProcAddress to resolve a single import.
// This is the standard Windows approach for live PE loading.
func resolveImport(libName, funcName string, ordinal uint16) uint64 {
	dll, err := syscall.LoadDLL(libName)
	if err != nil {
		return 0
	}
	if funcName != "" {
		proc, err := dll.FindProc(funcName)
		if err != nil {
			return 0
		}
		return uint64(proc.Addr())
	}
	// Ordinal import: GetProcAddress with ordinal as the name (MAKEINTRESOURCE)
	r, _, _ := procGetProcAddress.Call(
		uintptr(dll.Handle),
		uintptr(ordinal),
	)
	return uint64(r)
}
