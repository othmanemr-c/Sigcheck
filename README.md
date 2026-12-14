<p align="center">
  <img src="assets/logo.png" alt="SigCheck" width="300">
</p>

<h1 align="center">SigCheck</h1>

<p align="center">
  Advanced Windows Defender signature analyzer and evasion research toolkit. Written in Go.
</p>

SigCheck isolates the exact bytes that trigger Microsoft Defender detections, then gives you everything you need to understand and act on them: behavioral analysis, cloud verdict diffing, YARA rule generation, auto-patching, VDM signature database cross-referencing, and more.

Built as a modern, feature-complete replacement for [DefenderCheck](https://github.com/matterpreter/DefenderCheck) — which is now flagged by Defender itself (`VirTool:MSIL/BytzChk.C!MTB`).

## Why Go?

DefenderCheck is written in C# (.NET), which means it gets scanned by AMSI and flagged by the same engine it's supposed to test. SigCheck is a native Go binary — no .NET runtime, no AMSI hooks, no self-detection issues.

## Features

| Module | Command | Description |
|--------|---------|-------------|
| **Signature Isolation** | `scan` | Binary search to pinpoint exact bytes flagged by Defender |
| **Auto-Patcher** | `patch` | Automatically modify flagged bytes (NOP, XOR, byte-flip) |
| **Cloud Diffing** | `cloud` | Compare local vs. cloud-delivered Defender verdicts |
| **Before/After** | `compare` | Diff scan results before and after patching |
| **YARA Generator** | `yara` | Generate YARA rules from isolated signature bytes |
| **AMSI Scanner** | `amsi` | In-memory payload scanning via the AMSI COM interface |
| **MDE Behavioral** | `mde` | Simulate MDE-style behavioral/heuristic analysis with MITRE ATT&CK mapping |
| **VDM Cross-Ref** | `vdm` | Cross-reference binaries against extracted Defender VDM signature databases |
| **ETW Capture** | `etw` | Capture Defender ETW telemetry events during scans |
| **.NET Analysis** | `dotnet` | Parse .NET assemblies — IL metadata, #US heap strings, P/Invoke, suspicious APIs |
| **EDR Detection** | `edr` | Detect 35+ EDR/AV products, check ntdll userland hooks |
| **Defender Audit** | `info` | Read Defender configuration (exclusions, ASR rules, tamper protection) |
| **Script Scanner** | `script` | Line-level script scanning — isolate exactly which lines trigger Defender |
| **Format Detection** | `detect` | Auto-detect payload format (PE, shellcode, PS1, VBA, HTA, JScript) |

### What makes SigCheck different

- **Multi-signature detection** — Finds ALL signatures in a file, not just the first one
- **PE-aware splitting** — Splits by PE section (.text, .rdata, .data, .rsrc) then narrows within each
- **7 signature types** — STRING_MATCH, IMPORT_TABLE, CODE_PATTERN, DATA_PATTERN, RESOURCE, HEADER_ANOMALY, CERTIFICATE
- **MDE behavioral engine** — 100+ behavioral indicators mapped to MITRE ATT&CK across 10 analysis categories
- **VDM database integration** — Cross-reference against 17,000+ extracted Defender signature rules
- **OPSEC-aware** — VirusTotal links are opt-in (`--vt`) to avoid exposing IOCs
- **Script line-level scanning** — Knockout-based approach isolates exactly which lines in .ps1/.vbs/.bat/.hta scripts trigger detection, with broad signature detection
- **Multi-format support** — Auto-wraps non-PE payloads (shellcode, PS1, VBA, HTA, JScript) for scanning

## Installation

### From source

```bash
git clone https://github.com/othmanemr-c/Sigcheck.git
cd sigcheck
go build -o sigcheck.exe .
```

> **Note:** Must be built on Windows. The tool uses Windows-specific APIs (MpCmdRun.exe, AMSI, ETW, Windows services).

### Requirements

- **Go 1.22+**
- **Windows 10/11** with Windows Defender enabled
- **Administrator privileges** recommended (required for ETW capture and some Defender config queries)

## Usage

### Basic signature scan

```
sigcheck.exe scan malware.exe
```

Find all signatures with verbose output:

```
sigcheck.exe scan malware.exe --all -v
```

### Auto-patch detected signatures

```
sigcheck.exe patch malware.exe --out patched.exe
```

### Compare before and after

```
sigcheck.exe compare original.exe patched.exe
```

### Cloud verdict diffing

```
sigcheck.exe cloud malware.exe
```

Add VirusTotal hash lookup (OPSEC warning: exposes the hash):

```
sigcheck.exe cloud malware.exe --vt
```

### Generate YARA rule

```
sigcheck.exe yara malware.exe --out detection.yar
```

### MDE behavioral analysis

```
sigcheck.exe mde malware.exe
```

Output includes risk score, severity level, MITRE ATT&CK technique mapping, and detailed evidence for each indicator.

### VDM signature database cross-reference

Requires a local clone of [ExtractedDefender](https://github.com/HackingLZ/ExtractedDefender):

```bash
git clone https://github.com/HackingLZ/ExtractedDefender.git
```

```
sigcheck.exe vdm --db C:\path\to\ExtractedDefender malware.exe --top 20
```

Filter by confidence threshold:

```
sigcheck.exe vdm --db C:\path\to\ExtractedDefender malware.exe --min-confidence 0.8
```

Search by threat name or MITRE technique:

```
sigcheck.exe vdm --db C:\path\to\ExtractedDefender --query "mimikatz"
sigcheck.exe vdm --db C:\path\to\ExtractedDefender --query "T1003"
```

### AMSI in-memory scan

```
sigcheck.exe amsi payload.bin
```

### ETW event capture

```
sigcheck.exe etw malware.exe
```

### .NET assembly analysis

```
sigcheck.exe dotnet SharpHound.exe
```

### EDR/AV detection

```
sigcheck.exe edr
```

### Defender configuration audit

```
sigcheck.exe info
```

### Script line-level scan

```
sigcheck.exe script malicious.ps1
```

Supports: `.ps1`, `.psm1`, `.psd1`, `.vbs`, `.vba`, `.bat`, `.cmd`, `.hta`, `.js`, `.jse`

Uses a knockout approach — blanks out sections while keeping the file intact, then narrows down to the exact lines that trigger detection. When the entire file is part of the signature (common with well-known tools), it flags a **broad signature** and recommends a full rewrite.

### Format detection

```
sigcheck.exe detect payload.bin
```

## Architecture

```
sigcheck/
├── main.go                        # Entry point
├── cmd/
│   ├── root.go                    # CLI commands and orchestration
│   └── compare.go                 # Compare command
├── pkg/
│   ├── scanner/                   # Defender scanning (MpCmdRun + AMSI)
│   ├── splitter/                  # PE-aware binary splitting engine
│   ├── analyzer/                  # Signature classification (7 types)
│   ├── patcher/                   # Auto-patching (NOP, XOR, byte-flip)
│   ├── cloud/                     # Cloud verdict diffing + threat parsing
│   ├── mde/                       # MDE behavioral analysis engine
│   ├── vdm/                       # VDM signature database parser
│   ├── edr/                       # EDR/AV product detection
│   ├── defender/                  # Defender config reader
│   ├── dotnet/                    # .NET assembly parser
│   ├── etw/                       # ETW event capture
│   ├── scriptscan/                # Script line-level scanner (knockout approach)
│   ├── multiformat/               # Multi-format payload detection
│   ├── yaragen/                   # YARA rule generator
│   ├── reporter/                  # Output formatting (console, JSON)
│   └── ui/                        # Terminal UI (banner, colors, tables)
└── internal/
    └── pe/                        # PE parser (sections, imports, strings)
```

## Example output

### Scan (mimikatz.exe)

```
  [!] DETECTED: 2 signature(s) found

  Signature #1
    Offset:     0x00000400 (1024)
    Length:     56 bytes
    Section:    .text
    Type:       CODE_PATTERN | Confidence: 95%

  Signature #2
    Offset:     0x000FE200 (1040896)
    Length:     38 bytes
    Section:    .rdata
    Type:       STRING_MATCH | Confidence: 90%
```

### MDE behavioral analysis (mimikatz.exe)

```
  Risk Score:  10.0 / 10.0  [CRITICAL]
  Indicators:  21 found
  MITRE:       T1003, T1003.002, T1021.002, T1055, T1055.001, ...

  [CRITICAL] Remote thread creation
      Creates thread in remote process -- process injection
      Evidence:  Import: CreateRemoteThread
      MITRE:     T1055.001

  [CRITICAL] SAM database access
      Connects to SAM database -- local credential dump
      Evidence:  Import: SamIConnect
      MITRE:     T1003.002
```

### VDM cross-reference (mimikatz.exe)

```
  Total matches:       2745
  Unique threats:      62

  [1] Behavior:Win32/DllInject.SB          1 match   90%
  [2] Behavior:Win32/ActiveConnToAttackerServer.I   1 match   90%
  [3] Behavior:Win32/MpTamperEx.B         24 matches  70%
```

### Script scan (Nishang Find-WMILocalAdminAccess.ps1)

```
  Lines:               92
  Scans performed:     265

  [!] DETECTED: Unknown

  Status: DETECTED (Unknown)
  Flagged regions: 1
  Total scans: 265

  [BROAD SIGNATURE] Detection depends on the entire file structure.
  Patching individual lines will not evade this signature.
  Consider: full rewrite, heavy obfuscation, or tool replacement.

  [SIG 1] Lines 1-92 flagged

  >  1 | function Find-WMILocalAdminAccess
  >  2 | {
  >  3 | <#
  >  4 | .SYNOPSIS
     ...
```

## Disclaimer

This tool is intended for authorized security testing, red team operations, and defensive research only. Use it only on systems you own or have explicit written permission to test. The authors are not responsible for any misuse or damage caused by this tool.

## Credits

- [DefenderCheck](https://github.com/matterpreter/DefenderCheck) by Matt Hand — original concept
- [ExtractedDefender](https://github.com/HackingLZ/ExtractedDefender) by HackingLZ — VDM signature database
- [MITRE ATT&CK](https://attack.mitre.org/) — technique mapping framework

## License

MIT
