# Keylogger Detector

> `keylogger-detector/keylogger_detector.py` - Updated in v2

## Problem
Keyloggers and infostealers capture credentials before MFA or encryption can help.

## Threat model
Malware hooking keyboard input and shipping it out, persisted via Run keys, Winlogon or startup folders (Linux: /dev/input readers, LD_PRELOAD).

## What it does
- **Windows: PE import-table scan** of every running executable for keystroke-capture APIs (SetWindowsHookEx, GetAsyncKeyState, Raw Input), scored by co-occurring network APIs and user-writable launch paths
- Process enumeration via PowerShell `Get-CimInstance` (WMIC is removed in Windows 11 24H2+)
- Persistence: Run/RunOnce (incl. WOW6432Node and Policies), Winlogon Shell/Userinit tampering (T1547.004), startup folders, launches from AppData/Temp or script hosts
- **Linux**: processes holding `/dev/input/event*` open, `/etc/ld.so.preload`; systemd/cron/autostart locations; macOS guidance
- Name signatures, suspicious log files, suspicious ports

## Usage
```bash
python keylogger_detector.py --scan full
python keylogger_detector.py --scan hooks --output-json hooks.json
```

## How detection works
- Capability-based: renaming a binary defeats name lists, but it still has to import capture APIs.
- HIGH requires capture + network APIs + running from a user-writable folder; legitimate hotkey/remote tools appear as LOW for review.

## Output and exit codes
Human-readable report on stdout; `--output-json` where listed in `--help`. Exit codes: Report tool.

## What changed in v2
- Replaced the wmic command-line grep (which could never see API names) with real PE import analysis; added Linux and persistence coverage.

## Limitations
- Packed/obfuscated binaries resolve imports at runtime and evade import scanning.
- Kernel-mode/hardware keyloggers are out of scope; use EDR.

## References
- [MITRE T1056.001 Keylogging](https://attack.mitre.org/techniques/T1056/001/)

---
Part of the [Security Tools Portfolio](../README.md). Run the test suite with `python -m pytest tests`.
