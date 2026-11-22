//go:build !windows

package main

func loadedDLLBase(dllName string) uint64                                                  { return 0 }
func resolveImport(libName, funcName string, ordinal uint16) uint64                        { return 0 }
func registerExceptionHandlers(pdataAddr uintptr, entryCount uint32, baseAddr uintptr) bool { return false }
func flushICache(baseAddr uintptr, size uintptr)                                           {}
func patchPEBImageBase(newBase uintptr) (uintptr, bool)                                    { return 0, false }
func restorePEBImageBase(oldBase uintptr)                                                  {}
func patchLoaderEntry(origBase, newBase, newEP uintptr, newSize uint32) bool                { return false }
func restoreLoaderEntry()                                                                  {}
func activatePEManifest(pePath string) (hActCtx, cookie uintptr, ok bool)                  { return 0, 0, false }
func deactivatePEManifest(hActCtx, cookie uintptr)                                         {}
