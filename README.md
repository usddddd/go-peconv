# go-peconv

A pure-Go port of [hasherezade/libpeconv](https://github.com/hasherezade/libpeconv) — a library for loading, parsing, and manipulating Portable Executable (PE) files.

**No CGo. No external dependencies. Works on Linux, macOS, and Windows.**

---

## Features

| Module | What it does |
|---|---|
| `pe_hdrs_helper` | Parse DOS/PE headers, optional header (PE32 & PE32+), section headers, data directories |
| `pe_raw_to_virtual` | Expand a raw (on-disk) PE image into its virtual (in-memory) layout |
| `pe_virtual_to_raw` | Collapse a virtual PE image back to raw / re-align it |
| `relocate` | Apply or strip base relocations; VA↔RVA disambiguation |
| `exports_lookup` | Look up exported functions by name or ordinal; detect forwarders |
| `imports_loader` | Walk import descriptors, fill the IAT with a custom resolver |
| `delayed_imports_loader` | Same for delay-load (`IMAGE_DELAY_IMPORT_DESCRIPTOR`) |
| `tls_parser` | Enumerate TLS callbacks (handles both VA and RVA pointers) |
| `exceptions_parser` | Enumerate `.pdata` / `RUNTIME_FUNCTION` entries (x64 SEH) |
| `resource_parser` | Walk the resource directory tree; extract resource data |
| `hooks` | Patch / restore IAT entries and arbitrary byte ranges |
| `caves` | Find contiguous padding regions suitable for code injection |
| `exports_mapper` | Multi-module exports cache; produces a `FunctionResolver` |
| `fix_imports` | Collect the full import map; look up a function by its resolved VA |
| `find_base` | Scan arbitrary memory for a PE header by magic bytes |
| `pe_loader` | High-level: map a raw PE, apply relocs, fill imports, return ready-to-run buffer |
| `pe_dumper` | Write a mapped PE buffer back to disk (virtual→raw + file) |
| `buffer_util` | Bounds-checked pointer validation, C-string reads, padding detection |
| `util` | Alignment helpers, name normalization, DLL short-name extraction |

Platform notes:
- `AllocPeBuffer` / `FreePeBuffer` call `VirtualAlloc` / `VirtualFree` on Windows and fall back to `make` / GC on other platforms.
- Everything except actual execution is usable on Linux and macOS (useful for unpacking / static analysis pipelines).

---

## Requirements

- Go 1.21 or later
- No C compiler required (pure Go)

---

## Installation

```bash
go get github.com/usddddd/go-peconv
```

Or clone and use a local replace directive:

```bash
git clone https://github.com/usddddd/go-peconv.git
```

```go
// go.mod
require github.com/usddddd/go-peconv v0.0.0
replace github.com/usddddd/go-peconv => ../peconv
```

---

## Quick start

```go
package main

import (
    "fmt"
    "os"
    "github.com/usddddd/go-peconv/peconv"
)

func main() {
    raw, _ := os.ReadFile("notepad.exe")

    // Map the raw PE into its virtual layout
    mapped, size := peconv.PeRawToVirtual(raw)
    fmt.Printf("mapped %d bytes, image size 0x%x\n", len(mapped), size)

    // Inspect headers
    fmt.Printf("64-bit:     %v\n", peconv.Is64Bit(mapped))
    fmt.Printf("Image base: 0x%X\n", peconv.GetImageBase(mapped))
    fmt.Printf("Entry RVA:  0x%X\n", peconv.GetEntryPointRVA(mapped))

    // List exported functions
    for _, name := range peconv.GetExportedNames(mapped) {
        rva := peconv.GetExportedFunc(mapped, name, 0)
        fmt.Printf("  export %-40s  RVA 0x%08X\n", name, rva)
    }

    // Walk imports
    peconv.WalkImportThunks(mapped, func(lib, fn string, ord uint16, thunkRVA uint32) {
        fmt.Printf("  import %s!%s\n", lib, fn)
    })

    // Full load with a custom resolver (Windows: wire up LoadLibrary/GetProcAddress)
    resolver := func(lib, fn string, ord uint16) uint64 {
        return 0 // return the actual function address here
    }
    loaded := peconv.LoadPEFromBytes(raw, 0, resolver)
    if loaded != nil {
        defer peconv.FreePeBuffer(loaded)
        fmt.Printf("loaded at 0x%X\n", peconv.GetImageBase(loaded))
    }
}
```

---

## Demo programs

### pe_parser — PE file inspector

Prints headers, sections, imports, exports, relocations, TLS callbacks, exception handlers, code caves, and resources for any PE file.

**Build:**

```bash
go build -o pe_parser ./cmd/pe_parser
```

**Run:**

```bash
# Linux / macOS (static analysis of any PE)
./pe_parser /path/to/payload.exe

# Windows
pe_parser.exe C:\Windows\System32\notepad.exe
```

**Example output:**

```
=== PE Parser — notepad.exe ===

[+] Architecture : PE32+ (x64)
[+] Image base   : 0x0000000140000000
[+] Image size   : 0x00027000 (159744 bytes)
[+] Entry point  : RVA 0x000183A4
[+] Has relocs   : true
[+] Is .NET      : false
[+] Sections     : 7

[ Sections ]
  Name        VirtAddr  VirtSize  RawOff    RawSize   Characteristics
  ----------------------------------------------------------------------
  .text       00001000  00018D2C  00000400  00018E00  0x60000020
  .rdata      0001A000  0000A810  00019200  0000AA00  0x40000040
  .data       00025000  000006E8  00023C00  00000200  0xC0000040
  ...

[ Exports ] (0 named)
  (none)

[ Imports ]
  KERNEL32.dll
    HeapFree                                 thunk RVA 0x0001A168
    HeapAlloc                                thunk RVA 0x0001A170
    ...
```

---

### run_pe — manual PE loader

Loads a PE file into memory, applies relocations, resolves imports (using the in-process `ExportsMapper`), and optionally executes the entry point.

**Build:**

### Linux build
```bash
go build -o run_pe ./cmd/run_pe
```

### Windows build on wsl
```powershell
GOOS=windows GOARCH=amd64 go build -o run_pe.exe ./cmd/run_pe
```

**Run:**

```bash
# Load + dump (all platforms — useful for unpacking)
./run_pe payload.exe

# Load at a specific base address
./run_pe payload.exe 0x500000

# Windows: if all imports resolve, the entry point is called
run_pe.exe payload.exe
```

On non-Windows platforms the mapped image is written to `payload_dump.bin` for offline analysis instead of being executed (the `make`-backed allocation is not executable).

**Extending with a live resolver (Windows):**

```go
// In cmd/run_pe/main.go, replace baseFor with:
import "golang.org/x/sys/windows"

baseFor := func(dllName string) uint64 {
    h, _ := windows.LoadDLL(dllName)
    if h == nil { return 0 }
    return uint64(h.Handle)
}
```

---

## Running the tests

```bash
go test ./peconv/ -v
```

Expected output:

```
=== RUN   TestGetNTHdrsOffset
--- PASS: TestGetNTHdrsOffset (0.00s)
=== RUN   TestIs64Bit
--- PASS: TestIs64Bit (0.00s)
=== RUN   TestGetImageSize
--- PASS: TestGetImageSize (0.00s)
=== RUN   TestGetImageBase
--- PASS: TestGetImageBase (0.00s)
=== RUN   TestGetEntryPointRVA
--- PASS: TestGetEntryPointRVA (0.00s)
=== RUN   TestUpdateImageBase
--- PASS: TestUpdateImageBase (0.00s)
=== RUN   TestRoundUpToUnit
--- PASS: TestRoundUpToUnit (0.00s)
=== RUN   TestValidatePtr
--- PASS: TestValidatePtr (0.00s)
=== RUN   TestReadCString
--- PASS: TestReadCString (0.00s)
=== RUN   TestPeRawToVirtual
--- PASS: TestPeRawToVirtual (0.00s)
=== RUN   TestRelocateModule
--- PASS: TestRelocateModule (0.00s)
PASS
ok  	github.com/go-peconv/peconv/peconv	0.002s
```

---

## Module layout

```
go-peconv/
├── go.mod
├── README.md
├── peconv/                      ← library package
│   ├── types.go                 ← all PE structure definitions & constants
│   ├── buffer_util.go
│   ├── util.go
│   ├── pe_hdrs_helper.go
│   ├── pe_raw_to_virtual.go
│   ├── pe_virtual_to_raw.go
│   ├── relocate.go
│   ├── exports_lookup.go
│   ├── imports_loader.go
│   ├── delayed_imports_loader.go
│   ├── tls_parser.go
│   ├── exceptions_parser.go
│   ├── resource_parser.go
│   ├── hooks.go
│   ├── caves.go
│   ├── exports_mapper.go
│   ├── fix_imports.go
│   ├── find_base.go
│   ├── pe_loader.go
│   ├── pe_dumper.go
│   ├── alloc_windows.go         ← VirtualAlloc/VirtualFree (build: windows)
│   ├── alloc_other.go           ← make/GC fallback   (build: !windows)
│   ├── doc.go
│   └── pe_hdrs_helper_test.go
└── cmd/
    ├── pe_parser/
    │   └── main.go              ← PE inspector demo
    └── run_pe/
        ├── main.go              ← manual loader demo
        ├── execute_windows.go   ← entry-point call (build: windows)
        └── execute_other.go     ← no-op + dump     (build: !windows)
```

---

## Key type reference

```go
// Custom import resolver — return the absolute VA for a function,
// or 0 if unavailable.
type FunctionResolver func(libName, funcName string, ordinal uint16) uint64

// Called once per relocation entry during ProcessRelocationTable.
// buf is the full PE buffer; relocFieldOff is the byte offset of the
// field to patch.  Return false to abort the walk.
type RelocBlockCallback func(buf []byte, relocFieldOff int) bool

// Called once per imported thunk during WalkImportThunks /
// WalkDelayImportThunks.
type ImportThunkCallback func(libName, funcName string, ordinal uint16, thunkRVA uint32)
```

---

## Differences from the C++ original

| C++ | Go |
|---|---|
| `t_function_resolver` interface | `FunctionResolver` function type |
| `RelocBlockCallback` class hierarchy | `RelocBlockCallback` function type |
| `FillImportThunks<T>` template | unified `FillImports` using `Is64Bit` branch |
| `VirtualAlloc` / `free_aligned` | `AllocPeBuffer` / `FreePeBuffer` (platform split via build tags) |
| `get_module_via_peb` | not ported (PEB walk requires platform-specific unsafe assembly) |
| `remote_pe_reader` | not ported (requires `ReadProcessMemory` and Windows handles) |
| `is_bad_read_ptr` | replaced by slice bounds checks throughout |


---

## Building main.c
### Windows
cl cmd\test_payload\main.c user32.lib gdi32.lib /link /SUBSYSTEM:WINDOWS
### *Nix
x86_64-w64-mingw32-gcc -o test_payload.exe cmd\test_payload\main.c -mwindows

---

## License

BSD 2-Clause — same as the original libpeconv.

Original C++ library by [hasherezade](https://github.com/hasherezade/libpeconv).
