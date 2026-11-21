//go:build !windows

package main

func loadedDLLBase(dllName string) uint64 {
	return 0
}
