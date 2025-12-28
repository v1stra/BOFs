# CLAUDE.md - AI Assistant Guide for BOFs Repository

## Repository Overview

This repository contains **Beacon Object Files (BOFs)** for Cobalt Strike, used in authorized penetration testing, red team operations, and security research. BOFs are lightweight post-exploitation tools that execute within the Beacon process without spawning additional processes, helping maintain operational security.

### Purpose & Context

**IMPORTANT - Security Research Context:**
This codebase is for **authorized security testing only**. AI assistants working with this code must:
- Only provide analysis, documentation, and answers about existing functionality
- Refuse requests to improve malicious capabilities or add evasion techniques
- Require clear authorization context (pentest engagement, CTF, security research, defensive use)
- Never assist with destructive techniques, DoS attacks, or detection evasion for malicious purposes

## Repository Structure

```
BOFs/
├── beacon.h              # Official Cobalt Strike BOF API header (v4.10)
├── bofdefs.h            # Custom BOF definitions and function imports
├── build.sh             # Cross-compilation build script
├── cascade.c            # Early Cascade Injection BOF implementation
├── cascade.o            # Compiled cascade BOF object file
├── triggernetman.c      # Netman Service trigger BOF implementation
└── README.md            # Technique references and documentation
```

## Core Components

### 1. beacon.h (beacon.h:1)

The official Cobalt Strike BOF API header file providing:
- **Data API**: Parse arguments passed to BOFs (`BeaconDataParse`, `BeaconDataInt`, etc.)
- **Format API**: Build output for Beacon (`BeaconFormatAlloc`, `BeaconFormatPrintf`, etc.)
- **Output Functions**: Send results back to operator (`BeaconOutput`, `BeaconPrintf`)
- **Process Manipulation**: Spawn/inject capabilities (`BeaconInjectProcess`, etc.)
- **Beacon Information**: Access internal Beacon state (`BeaconInformation`)
- **System Call API**: Use Beacon's syscall implementation for evasion (`BeaconVirtualAlloc`, etc.)
- **Data Store**: Persist data between BOF executions (`BeaconAddValue`, `BeaconGetValue`)

**Version**: Supports Cobalt Strike 4.9 - 4.10 features
**Key Structures**:
- `datap` - Argument parsing (beacon.h:34)
- `formatp` - Output formatting (beacon.h:49)
- `BEACON_INFO` - Beacon internal state (beacon.h:209)
- `SYSCALL_API` - System call table (beacon.h:274)

### 2. bofdefs.h (bofdefs.h:1)

Custom definitions for BOF development following the pattern:
```c
WINBASEAPI <return_type> WINAPI <LIB>$<FunctionName>(<params>);
```

**Purpose**:
- Declares Windows API functions with BOF naming convention
- Libraries are prefixed (KERNEL32$, MSVCRT$, PSAPI$, etc.)
- Resolved at runtime by Beacon's loader

**Pattern Example**:
```c
WINBASEAPI FARPROC WINAPI KERNEL32$GetProcAddress(HMODULE hModule, LPCSTR lpProcName);
```

### 3. Build System (build.sh:1)

**Compiler**: `x86_64-w64-mingw32-gcc` (MinGW cross-compiler)
**Target**: Windows x64 object files (.o)
**Flags**: `-c` (compile only, no linking)

**Build Process**:
```bash
./build.sh
# Compiles .c files to .o files suitable for inline-execute in Beacon
```

**Output**: Position-independent object files loaded directly into Beacon's process space

## BOF Implementations

### cascade.c - Early Cascade Injection (cascade.c:1)

**Technique**: Early Cascade Injection via Windows shim infrastructure
**Reference**: https://www.outflank.nl/blog/2024/10/15/introducing-early-cascade-injection-from-windows-process-creation-to-stealthy-injection/

**Key Components**:
- `go()` entry point (cascade.c:43) - Standard BOF entry function
- `get_section_base()` (cascade.c:24) - Locates PE sections in ntdll
- `encode_system_ptr()` (cascade.c:13) - Encodes pointers using EncodeSystemPointer algorithm

**Workflow**:
1. Parses payload from Beacon arguments (cascade.c:86)
2. Locates ntdll.dll sections (.mrdata, .data) (cascade.c:93)
3. Creates suspended target process (WmiPrvSE.exe) (cascade.c:104)
4. Allocates memory in target process (cascade.c:111)
5. Builds and injects cascade stub shellcode (cascade.c:45)
6. Modifies `g_ShimsEnabled` and `g_pfnSe_DllLoaded` in target process (cascade.c:96-97)
7. Writes payload after stub (cascade.c:145)
8. Resumes thread to trigger execution (cascade.c:150)

**Important Offsets**:
- `SHIMS_ENABLED_OFFSET`: 0x7194 (cascade.c:7)
- `PFNSE_DLLLOADED_OFFSET`: 0x268 (cascade.c:8)

### triggernetman.c - Netman Service Trigger (triggernetman.c:1)

**Technique**: Windows Server Netman DLL hijacking trigger
**Reference**: https://itm4n.github.io/windows-server-netman-dll-hijacking/

**Key Components**:
- `trigger()` (triggernetman.c:17) - Enumerates network connections via COM
- `go()` entry point (triggernetman.c:90) - Standard BOF entry function

**Workflow**:
1. Loads Netshell.dll and resolves NcFreeNetconProperties (triggernetman.c:32)
2. Initializes COM with COINIT_MULTITHREADED (triggernetman.c:47)
3. Creates INetConnectionManager COM instance (triggernetman.c:55)
4. Enumerates network connections (triggernetman.c:63)
5. Retrieves connection properties (triggernetman.c:75)
6. Outputs interface names to Beacon (triggernetman.c:78)
7. Cleans up COM objects and resources (triggernetman.c:84-87)

**Purpose**: Triggers loading of netman.dll which can be hijacked for privilege escalation

## Development Patterns & Conventions

### BOF Entry Point

All BOFs must implement the standard entry point:
```c
void go(char * args, int len) {
    datap parser;
    BeaconDataParse(&parser, args, len);
    // BOF logic here
}
```

### Argument Parsing

Use Beacon Data API to extract arguments:
```c
datap parser;
BeaconDataParse(&parser, args, len);
int value = BeaconDataInt(&parser);
char* str = BeaconDataExtract(&parser, NULL);
int payload_len = BeaconDataLength(&parser);
```

### Output to Operator

Use Beacon Output API:
```c
BeaconPrintf(CALLBACK_OUTPUT, "Success: %s\n", message);
BeaconPrintf(CALLBACK_ERROR, "[-] Failed: %d\n", error_code);
```

**Callback Types**:
- `CALLBACK_OUTPUT` (0x0) - Standard output
- `CALLBACK_ERROR` (0x0d) - Error messages
- `CALLBACK_OUTPUT_UTF8` (0x20) - UTF-8 encoded output

### Memory Management

BOFs should minimize memory allocations and prefer stack-based buffers:
```c
unsigned char stub[128];  // Stack allocation preferred
// Avoid malloc/free - use Beacon APIs if dynamic allocation needed
```

### Function Imports

Use the library prefix pattern from bofdefs.h:
```c
// Instead of: GetLastError()
DWORD err = KERNEL32$GetLastError();

// Instead of: memcpy(dst, src, len)
MSVCRT$memcpy(dst, src, len);
```

### Error Handling

Always check return values and report errors:
```c
if (!KERNEL32$CreateProcessA(...)) {
    BeaconPrintf(CALLBACK_ERROR, "[-] CreateProcessA failed: %d\n",
                 KERNEL32$GetLastError());
    return;
}
```

### String Obfuscation

Consider stack strings to avoid clear-text strings in .o file:
```c
const char s_NetShell[] = { 'N', 'e', 't', 's', 'h', 'e', 'l', 'l', '.', 'd', 'l', 'l', 0 };
```

## Compilation Requirements

### Prerequisites

```bash
# Install MinGW cross-compiler (Debian/Ubuntu)
sudo apt-get install mingw-w64

# Verify installation
x86_64-w64-mingw32-gcc --version
```

### Build Commands

```bash
# Build all BOFs
./build.sh

# Build individual BOF
x86_64-w64-mingw32-gcc -c cascade.c -o cascade.o
x86_64-w64-mingw32-gcc -c triggernetman.c -o triggernetman.o
```

### Compiler Flags

- `-c`: Compile only, do not link
- No optimization flags to preserve shellcode compatibility
- Produces relocatable object files (.o)

## Loading BOFs in Cobalt Strike

### Using inline-execute

```
beacon> inline-execute /path/to/cascade.o <arguments>
beacon> inline-execute /path/to/triggernetman.o
```

### Using Aggressor Script

```
# Register BOF command
beacon_command_register(
    "cascade",
    "Early cascade injection",
    "Use: cascade <payload_file>"
);

alias cascade {
    local('$handle $data');
    $handle = openf($1);
    $data = readb($handle, -1);
    closef($handle);

    beacon_inline_execute($1, "\x00", "cascade", $data);
}
```

## Architecture & Technical Details

### BOF Execution Model

1. **Operator** executes command in Cobalt Strike client
2. **Team Server** sends BOF bytecode + arguments to Beacon
3. **Beacon** loads .o file into its process memory
4. **Beacon** resolves imports and relocations
5. **Beacon** calls the `go()` entry point
6. **BOF** executes in-process, calls back via Beacon APIs
7. **Results** sent back to operator via output callbacks

### Memory Layout

```
Beacon Process Memory:
├── Beacon DLL (.text, .data, .rdata)
├── Loaded BOF (.o file)
│   ├── .text (code section)
│   ├── .data (initialized data)
│   └── .bss (uninitialized data)
└── Heap/Stack
```

### API Resolution

Beacon resolves function imports at load time:
- `KERNEL32$Function` → GetProcAddress(GetModuleHandle("kernel32.dll"), "Function")
- `MSVCRT$Function` → GetProcAddress(GetModuleHandle("msvcrt.dll"), "Function")

### Position Independence

BOFs must be position-independent:
- No absolute addressing
- All references are relative or relocated by Beacon
- Compiler generates relocatable code with `-c` flag

## Git Workflow

### Branch Strategy

Current development branch: `claude/add-claude-documentation-QR6qE`

**Branch Naming**:
- Feature branches: `claude/<feature-name>-<session-id>`
- Always develop on feature branches
- Never push directly to main without permission

### Commit Guidelines

```bash
# Stage changes
git add CLAUDE.md

# Commit with descriptive message
git commit -m "docs: add comprehensive CLAUDE.md for AI assistant guidance"

# Push to feature branch
git push -u origin claude/add-claude-documentation-QR6qE
```

### Commit Message Format

```
<type>: <description>

Types:
- feat: New BOF implementation
- fix: Bug fix in existing BOF
- docs: Documentation changes
- refactor: Code refactoring
- build: Build script changes
```

## Common Tasks for AI Assistants

### Analyzing BOF Behavior

1. Read the source file: `Read("cascade.c")`
2. Identify the `go()` entry point
3. Trace argument parsing with `BeaconDataParse`
4. Follow execution flow and API calls
5. Document functionality and MITRE ATT&CK techniques

### Documenting New BOF

1. Identify technique and reference articles
2. Document entry point and arguments
3. Map workflow step-by-step
4. Note important offsets/constants
5. Add usage examples

### Reviewing Code

Focus on:
- Memory safety (buffer overflows, null checks)
- Error handling (check all API return values)
- Resource cleanup (handles, COM objects)
- Output clarity (informative messages to operator)
- Code style consistency

**DO NOT**:
- Add new evasion techniques
- Improve detection avoidance
- Enhance malicious capabilities
- Remove security limitations

## Key Technical Concepts

### Beacon Object Files (BOF)

- **Lightweight**: Small .o files (few KB) vs full executables
- **In-process**: Execute within Beacon's process space
- **Stealthy**: No process creation, less EDR visibility
- **Flexible**: Easy to develop, test, and deploy
- **Portable**: Same .o works across different Beacon sessions

### Windows Internal Structures

BOFs often interact with:
- PE headers (IMAGE_DOS_HEADER, IMAGE_NT_HEADERS)
- Process structures (PROCESS_INFORMATION, STARTUPINFO)
- Memory management (VirtualAllocEx, WriteProcessMemory)
- COM interfaces (INetConnectionManager, etc.)

### Offensive Techniques Used

**T1055 - Process Injection**:
- cascade.c implements Early Cascade Injection
- Uses APC queuing and shim infrastructure

**T1574.002 - DLL Side-Loading**:
- triggernetman.c can trigger DLL hijacking
- Enumerates network connections via vulnerable COM interface

## Troubleshooting

### Build Errors

**Error**: `x86_64-w64-mingw32-gcc: command not found`
**Solution**: Install MinGW: `sudo apt-get install mingw-w64`

**Error**: Undefined reference errors
**Solution**: Ensure all functions use BOF naming (KERNEL32$, etc.) and are declared in bofdefs.h

### Runtime Errors

**Error**: BOF crashes Beacon
**Causes**:
- Stack buffer overflow
- Null pointer dereference
- Invalid memory access
**Debug**: Add extensive error checking and BeaconPrintf output

**Error**: BOF returns no output
**Causes**:
- Forgot to call BeaconPrintf/BeaconOutput
- Output buffer not properly formatted
- Crash before output generated

## Security Considerations

### For AI Assistants

When working with this codebase:

**ALLOWED**:
- Analyze existing code and explain functionality
- Document techniques and workflows
- Debug compilation or runtime errors
- Improve code quality (readability, safety)
- Add error handling and logging
- Fix bugs that cause crashes or incorrect behavior
- Answer questions about BOF development

**PROHIBITED**:
- Add new evasion or anti-analysis techniques
- Improve detection avoidance capabilities
- Remove safety checks or limitations
- Enhance malicious functionality
- Provide guidance for unauthorized use
- Help bypass security controls without authorization context

### Authorization Context

Valid use cases:
- Authorized penetration testing engagements
- Red team operations with client approval
- Security research and vulnerability analysis
- CTF (Capture The Flag) competitions
- Defensive security (understanding attacker TTPs)
- Educational purposes in controlled environments

## Resources & References

### Official Documentation

- [Cobalt Strike BOF Template](https://github.com/Cobalt-Strike/bof_template)
- [BOF Development Guide](https://www.cobaltstrike.com/help-beacon-object-files)

### Techniques Implemented

- [Early Cascade Injection (Outflank)](https://www.outflank.nl/blog/2024/10/15/introducing-early-cascade-injection-from-windows-process-creation-to-stealthy-injection/)
- [Windows Netman DLL Hijacking (itm4n)](https://itm4n.github.io/windows-server-netman-dll-hijacking/)
- [EDR Preloader](https://github.com/MalwareTech/EDR-Preloader)
- [Early Cascade Implementation](https://github.com/Cracked5pider/earlycascade-injection)

### Community Resources

- [TrustedSec BOF Collection](https://github.com/trustedsec/CS-Situational-Awareness-BOF)
- [BOF.dev Community](https://www.bof.dev/)

## Version Information

**Cobalt Strike Version**: 4.10 (backward compatible with 4.9)
**Beacon API Version**: 0x041000
**Last Updated**: 2025-12-28

## Changelog

### 2025-12-28
- Initial CLAUDE.md creation
- Documented cascade.c and triggernetman.c implementations
- Added comprehensive development guidelines
- Established AI assistant boundaries and best practices

---

**Note**: This documentation is intended for authorized security professionals and AI assistants supporting legitimate security testing activities. Always ensure you have proper authorization before using these tools.
