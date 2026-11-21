//go:build windows

package main

import "syscall"

func loadedDLLBase(dllName string) uint64 {
	dll, err := syscall.LoadDLL(dllName)
	if err != nil {
		return 0
	}
	return uint64(dll.Handle)
}
