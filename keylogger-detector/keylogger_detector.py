"""
Keylogger Detector
======================================================
A defensive security tool that scans the system for potential keylogger
activity by inspecting running processes, startup entries, keyboard hooks,
and suspicious file patterns.

Why this tool exists (security reasoning):
  Keyloggers capture every keystroke  -- passwords, credit cards, messages.
  They can be software-based (running as a process or DLL hook) or
  hardware-based (USB devices). Detection requires multi-signal analysis:
  process names, keyboard hooks, startup persistence, and behavioral patterns.

Features:
  - Process scanning for known keylogger signatures
  - Windows Registry startup scan
  - Keyboard hook detection (Windows API)
  - Suspicious file pattern detection
  - Running service analysis
  - Network connection analysis (phone-home detection)
  - Detection report with severity ratings
  - Cross-platform process scanning

Usage:
  python keylogger_detector.py --scan full
  python keylogger_detector.py --scan process
  python keylogger_detector.py --scan startup
  python keylogger_detector.py --scan hooks
  python keylogger_detector.py --scan files --path C:\\Users
  python keylogger_detector.py --scan full --output-json report.json

Limitations:
  - Cannot detect hardware keyloggers
  - Kernel-level rootkit keyloggers may hide from process listing
  - Some legitimate software (e.g., Synergy, accessibility tools) hooks keyboards
  - Windows-specific features require running on Windows
  - Admin/elevated privileges recommended for full scan
  - False positives are common; manual review required
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import subprocess
import time
from dataclasses import dataclass, asdict, field
from datetime import datetime
from typing import Dict, List, Optional, Set


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass
class Detection:
    category: str       # process, startup, hook, file, network
    severity: str       # CRITICAL, HIGH, MEDIUM, LOW, INFO
    name: str
    details: str
    evidence: str
    remediation: str


@dataclass
class ScanResult:
    scan_type: str
    platform: str
    timestamp: str
    duration_ms: float
    detections: List[Detection]
    summary: dict


# ---------------------------------------------------------------------------
# Known keylogger signatures
# ---------------------------------------------------------------------------
# Why: Signature-based detection matches known malware names/patterns.
# This is the same approach used by antivirus software.

KNOWN_KEYLOGGER_PROCESSES = {
    # Commercial/known keyloggers
    "ardamax", "keylogger", "kl_agent", "refog", "spytech", "spyrix",
    "realtime-spy", "actual_spy", "all_in_one_keylogger", "blazingtools",
    "elite_keylogger", "family_keylogger", "ghost_keylogger", "golden_eye",
    "hookexplorer", "hoverview", "imonitor", "iwantsoft", "keycaptor",
    "keycarrier", "keycollector", "keygrabber", "keylog", "keystroke",
    "kidlogger", "mspy", "netbull", "pckeylogger", "perfectkeylogger",
    "revealer", "screenspy", "shadowkeylogger", "sniperspy", "spyanytime",
    "spybuddy", "spyera", "staffcop", "winspy", "wolfeye",
    # Generic suspicious names
    "hookapp", "keyhook", "keysniff", "keyspy", "inputcapture",
    "stealthkey", "hiddenlogger", "silentlogger", "covertkey",
}

SUSPICIOUS_PROCESS_PATTERNS = [
    r"(?i)key\s*log",
    r"(?i)key\s*hook",
    r"(?i)key\s*capture",
    r"(?i)key\s*sniff",
    r"(?i)input\s*hook",
    r"(?i)keyboard\s*hook",
    r"(?i)spy\s*agent",
    r"(?i)screen\s*capture",
    r"(?i)screen\s*record",
    r"(?i)clipboard\s*monitor",
]

# Known legitimate processes that hook keyboards (exclude from alerts)
WHITELIST_PROCESSES = {
    "synergy", "barrier", "autohotkey", "ahk", "stickykeys",
    "filterkeys", "mousekeys", "narrator", "osk", "magnify",
    "teams", "zoom", "discord", "slack", "obs64", "obs32",
    "sharex", "greenshot", "snagit", "lightshot",
}

# Suspicious file extensions and patterns
SUSPICIOUS_FILE_PATTERNS = [
    r"(?i)key\s*log.*\.(txt|log|dat|csv)$",
    r"(?i)captured.*keys.*\.(txt|log)$",
    r"(?i)keystroke.*\.(txt|log|dat)$",
    r"(?i)input.*capture.*\.(txt|log)$",
]

# Suspicious registry locations (Windows)
STARTUP_REGISTRY_KEYS = [
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders\Startup",
    # Why these extra keys: commodity stealers (Agent Tesla, Snake, etc.)
    # use the 32-bit view and policy Run keys to dodge naive checks.
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
]

# Persistence values that point at user-writable folders are suspicious
# regardless of the binary's name.
SUSPICIOUS_LAUNCH_DIRS = re.compile(
    r"(?i)\\(?:appdata\\local\\temp|appdata\\roaming|users\\public|programdata"
    r"|windows\\temp|downloads)\\[^\\]+\.(?:exe|scr|vbs|js|ps1|bat|cmd|hta)"
    r"|powershell.*-(?:enc|encodedcommand|w(?:indowstyle)? hidden)|mshta|wscript|rundll32.*,")


# ---------------------------------------------------------------------------
# Process scanning
# ---------------------------------------------------------------------------

def scan_processes() -> List[Detection]:
    """
    Scan running processes for keylogger signatures.
    Why: Most software keyloggers run as a persistent process that captures
    keyboard events and writes them to a file or sends them to a server.
    """
    detections: List[Detection] = []
    system = platform.system()

    try:
        if system == "Windows":
            # Use tasklist on Windows
            result = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True, text=True, timeout=30,
            )
            lines = result.stdout.strip().split('\n')
            for line in lines:
                parts = line.strip().strip('"').split('","')
                if len(parts) >= 2:
                    proc_name = parts[0].strip('"').lower()
                    pid = parts[1].strip('"')
                    _check_process(proc_name, pid, detections)

        else:
            # Unix/Mac: use ps
            result = subprocess.run(
                ["ps", "aux"],
                capture_output=True, text=True, timeout=30,
            )
            for line in result.stdout.strip().split('\n')[1:]:
                parts = line.split()
                if len(parts) >= 11:
                    proc_name = parts[10].lower()
                    pid = parts[1]
                    _check_process(os.path.basename(proc_name), pid, detections)

    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        detections.append(Detection(
            category="process", severity="INFO",
            name="Process scan error",
            details=f"Could not complete process scan: {e}",
            evidence="N/A",
            remediation="Run with elevated privileges",
        ))

    return detections


def _check_process(proc_name: str, pid: str, detections: List[Detection]) -> None:
    """Check a single process against keylogger signatures."""
    clean_name = proc_name.replace('.exe', '').replace('.', '').lower()

    # Skip whitelisted
    if clean_name in WHITELIST_PROCESSES:
        return

    # Check known keylogger names
    if clean_name in KNOWN_KEYLOGGER_PROCESSES:
        detections.append(Detection(
            category="process", severity="CRITICAL",
            name=f"Known keylogger process: {proc_name}",
            details=f"Process '{proc_name}' (PID: {pid}) matches known keylogger signature",
            evidence=f"Process name match: {proc_name}",
            remediation="Kill the process immediately and investigate how it was installed. "
                       "Run a full antivirus scan.",
        ))
        return

    # Check suspicious patterns
    for pattern in SUSPICIOUS_PROCESS_PATTERNS:
        if re.search(pattern, proc_name):
            detections.append(Detection(
                category="process", severity="HIGH",
                name=f"Suspicious process: {proc_name}",
                details=f"Process '{proc_name}' (PID: {pid}) matches suspicious pattern: {pattern}",
                evidence=f"Pattern match: {pattern}",
                remediation="Investigate this process. Check its file location, publisher, "
                           "and behavior. Kill if unauthorized.",
            ))
            break


# ---------------------------------------------------------------------------
# Startup / Registry scanning (Windows)
# ---------------------------------------------------------------------------

def scan_startup() -> List[Detection]:
    """
    Scan Windows startup locations for keylogger persistence.
    Why: Keyloggers need to survive reboots. They typically register
    themselves in Run/RunOnce registry keys or startup folders.
    """
    detections: List[Detection] = []

    if platform.system() != "Windows":
        # Check Linux/Mac startup locations
        return _scan_unix_startup()

    try:
        import winreg  # type: ignore

        for hive_name, hive in [("HKCU", winreg.HKEY_CURRENT_USER),
                                 ("HKLM", winreg.HKEY_LOCAL_MACHINE)]:
            for reg_path in STARTUP_REGISTRY_KEYS:
                try:
                    key = winreg.OpenKey(hive, reg_path)
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, i)
                            value_lower = str(value).lower()

                            # Check against keylogger patterns
                            for kl in KNOWN_KEYLOGGER_PROCESSES:
                                if kl in value_lower:
                                    detections.append(Detection(
                                        category="startup", severity="CRITICAL",
                                        name=f"Keylogger in startup: {name}",
                                        details=f"Registry entry '{name}' in {hive_name}\\{reg_path} "
                                               f"contains known keylogger reference",
                                        evidence=f"Value: {value}",
                                        remediation="Remove this registry entry and delete the referenced file. "
                                                   "Run a full antivirus scan.",
                                    ))
                                    break

                            if reg_path.endswith("Winlogon"):
                                # Only Shell/Userinit matter here, and only when
                                # they deviate from the defaults.
                                if name.lower() not in ("shell", "userinit"):
                                    i += 1
                                    continue
                                if value_lower.strip().rstrip(",") in (
                                        "explorer.exe",
                                        r"c:\windows\system32\userinit.exe"):
                                    i += 1
                                    continue
                                detections.append(Detection(
                                    category="startup", severity="HIGH",
                                    name=f"Modified Winlogon {name}",
                                    details="Winlogon Shell/Userinit differs from the default "
                                            "(MITRE T1547.004)",
                                    evidence=f"Value: {value}",
                                    remediation="Restore the default value and investigate the "
                                                "extra program."))
                                i += 1
                                continue

                            if SUSPICIOUS_LAUNCH_DIRS.search(str(value)):
                                detections.append(Detection(
                                    category="startup", severity="MEDIUM",
                                    name=f"Startup entry launches from user-writable path: {name}",
                                    details=f"{hive_name}\\{reg_path} (MITRE T1547.001)",
                                    evidence=f"Value: {value}",
                                    remediation="Confirm the publisher; malware favours "
                                                "AppData/Temp and script hosts."))

                            for pattern in SUSPICIOUS_PROCESS_PATTERNS:
                                if re.search(pattern, value_lower):
                                    detections.append(Detection(
                                        category="startup", severity="HIGH",
                                        name=f"Suspicious startup entry: {name}",
                                        details=f"Registry entry '{name}' matches suspicious pattern",
                                        evidence=f"Value: {value}",
                                        remediation="Investigate this startup entry. Verify it's a "
                                                   "legitimate application.",
                                    ))
                                    break

                            i += 1
                        except OSError:
                            break
                    winreg.CloseKey(key)
                except OSError:
                    continue

    except ImportError:
        detections.append(Detection(
            category="startup", severity="INFO",
            name="Registry scan skipped",
            details="winreg module not available (non-Windows platform)",
            evidence="N/A",
            remediation="Run on Windows for full startup scan",
        ))

    # Also check startup folder
    startup_folder = os.path.expandvars(
        r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"
    )
    if os.path.exists(startup_folder):
        for item in os.listdir(startup_folder):
            item_lower = item.lower()
            for kl in KNOWN_KEYLOGGER_PROCESSES:
                if kl in item_lower:
                    detections.append(Detection(
                        category="startup", severity="CRITICAL",
                        name=f"Keylogger in startup folder: {item}",
                        details=f"File '{item}' in startup folder matches keylogger name",
                        evidence=f"Path: {os.path.join(startup_folder, item)}",
                        remediation="Delete this file and investigate its origin.",
                    ))
                    break

    return detections


def _scan_unix_startup() -> List[Detection]:
    """Scan Linux/Mac startup locations."""
    detections: List[Detection] = []
    startup_dirs = [
        os.path.expanduser("~/.config/autostart"),
        "/etc/xdg/autostart",
        os.path.expanduser("~/Library/LaunchAgents"),  # macOS
        "/Library/LaunchAgents",  # macOS
        "/Library/LaunchDaemons",  # macOS
        os.path.expanduser("~/.config/systemd/user"),
        "/etc/systemd/system",
        "/etc/cron.d",
    ]

    for sdir in startup_dirs:
        if os.path.exists(sdir):
            for item in os.listdir(sdir):
                item_lower = item.lower()
                for kl in KNOWN_KEYLOGGER_PROCESSES:
                    if kl in item_lower:
                        detections.append(Detection(
                            category="startup", severity="HIGH",
                            name=f"Suspicious startup entry: {item}",
                            details=f"File '{item}' in {sdir} matches keylogger pattern",
                            evidence=f"Path: {os.path.join(sdir, item)}",
                            remediation="Investigate and remove if unauthorized.",
                        ))
                        break

    return detections


# ---------------------------------------------------------------------------
# PE import-table analysis (Windows) / input-device access (Linux)
# ---------------------------------------------------------------------------
# Why imports instead of names: renaming a binary defeats every name list,
# but a keylogger still has to *call* the APIs that capture input. Reading
# the import table of each running executable is cheap, needs no admin
# rights and no third-party library.

# Capture primitives and what makes them suspicious in combination.
CAPTURE_APIS = {
    "setwindowshookexa", "setwindowshookexw",      # WH_KEYBOARD_LL hooks
    "getasynckeystate", "getkeyboardstate",       # key polling loops
    "registerrawinputdevices", "getrawinputdata",  # raw input capture
}
EXFIL_APIS = {
    "internetopena", "internetopenw", "httpsendrequesta", "httpsendrequestw",
    "winhttpopen", "urldownloadtofilea", "urldownloadtofilew", "send", "wsasend",
    "internetwritefile", "ftpputfilea", "ftpputfilew",
}
CLIPBOARD_SCREEN_APIS = {"getclipboarddata", "bitblt", "setclipboardviewer",
                          "addclipboardformatlistener"}
# Why ShowWindow is not here: nearly every GUI program imports it.
STEALTH_APIS = {"freeconsole", "setfileattributesa", "setfileattributesw"}


def pe_imports(path: str, max_bytes: int = 64 * 1024 * 1024) -> Set[str]:
    """Return lower-cased imported function names of a PE file (by-name only).

    Minimal parser: DOS header -> NT headers -> import data directory -> walk
    IMAGE_IMPORT_DESCRIPTORs. Handles PE32 and PE32+. Returns an empty set
    for anything malformed rather than raising.
    """
    import struct
    try:
        if os.path.getsize(path) > max_bytes:
            return set()
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return set()
    try:
        if data[:2] != b"MZ":
            return set()
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            return set()
        nsec = struct.unpack_from("<H", data, pe + 6)[0]
        opt_size = struct.unpack_from("<H", data, pe + 20)[0]
        opt = pe + 24
        magic = struct.unpack_from("<H", data, opt)[0]
        is64 = magic == 0x20B
        dd = opt + (112 if is64 else 96)
        imp_rva = struct.unpack_from("<I", data, dd + 8)[0]
        if not imp_rva:
            return set()
        sections = []
        sec = opt + opt_size
        for i in range(nsec):
            off = sec + i * 40
            vsize, vaddr, rsize, raw = struct.unpack_from("<IIII", data, off + 8)
            sections.append((vaddr, max(vsize, rsize), raw))

        def rva2off(rva: int) -> int:
            for vaddr, size, raw in sections:
                if vaddr <= rva < vaddr + size:
                    return rva - vaddr + raw
            raise ValueError("rva outside sections")

        names: Set[str] = set()
        desc = rva2off(imp_rva)
        thunk_size, flag = (8, 1 << 63) if is64 else (4, 1 << 31)
        for _ in range(512):  # descriptors
            oft, _ts, _fc, name_rva, ft = struct.unpack_from("<IIIII", data, desc)
            if not (oft or name_rva or ft):
                break
            t = rva2off(oft or ft)
            for _ in range(4096):  # thunks
                val = struct.unpack_from("<Q" if is64 else "<I", data, t)[0]
                if not val:
                    break
                if not val & flag:
                    hint_off = rva2off(val & 0x7FFFFFFF)
                    end = data.index(b"\0", hint_off + 2)
                    names.add(data[hint_off + 2:end].decode("ascii", "ignore").lower())
                t += thunk_size
            desc += 20
        return names
    except (struct.error, ValueError, IndexError):
        return set()


def _windows_process_paths() -> List[Dict[str, str]]:
    """List running processes with executable paths via PowerShell CIM.

    Why not wmic: WMIC is deprecated and is removed by default from
    Windows 11 24H2 onwards; Get-CimInstance is the supported replacement.
    """
    cmd = ["powershell", "-NoProfile", "-NonInteractive", "-Command",
           "Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath,"
           "CommandLine | ConvertTo-Json -Compress"]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=60).stdout
        rows = json.loads(out or "[]")
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError, ValueError):
        return []
    if isinstance(rows, dict):
        rows = [rows]
    return [{"pid": str(r.get("ProcessId", "")), "name": r.get("Name") or "",
             "path": r.get("ExecutablePath") or "", "cmd": r.get("CommandLine") or ""}
            for r in rows]


# Locations where legitimately installed software rarely runs from. A
# capture-capable binary running from here is far more suspicious.
USER_WRITABLE_HINTS = ("\\appdata\\local\\temp\\", "\\appdata\\roaming\\", "\\downloads\\",
                       "\\users\\public\\", "\\programdata\\", "\\windows\\temp\\")


def _classify_imports(imports: Set[str]) -> tuple:
    cap = imports & CAPTURE_APIS
    ex = imports & EXFIL_APIS
    clip = imports & CLIPBOARD_SCREEN_APIS
    stealth = imports & STEALTH_APIS
    return cap, ex, clip, stealth


def scan_keyboard_hooks() -> List[Detection]:
    """
    Find running programs able to capture keystrokes.
    Windows: import-table scan of each running executable for hook/polling
    APIs, scored by co-occurring exfiltration APIs and launch location.
    Linux: processes holding /dev/input/event* open, and /etc/ld.so.preload.
    """
    detections: List[Detection] = []
    system = platform.system()

    if system == "Linux":
        return _scan_linux_input()
    if system != "Windows":
        detections.append(Detection(
            category="hook", severity="INFO", name="Hook detection skipped",
            details="macOS: review System Settings > Privacy & Security > Input "
                    "Monitoring and Accessibility; any unexpected app there can log keys.",
            evidence="N/A", remediation="Revoke Input Monitoring for unknown apps"))
        return detections

    procs = _windows_process_paths()
    if not procs:
        detections.append(Detection(
            category="hook", severity="INFO", name="Hook detection limited",
            details="Could not enumerate process paths via PowerShell CIM",
            evidence="N/A", remediation="Run from an elevated prompt"))
        return detections

    seen: Dict[str, Set[str]] = {}
    windir = os.environ.get("WINDIR", r"C:\Windows").lower()
    for p in procs:
        path = p["path"]
        if not path:
            continue
        key = path.lower()
        if key.startswith(windir + "\\"):
            continue  # OS binaries (explorer hooks hotkeys); judged by Defender, not names
        if key not in seen:
            seen[key] = pe_imports(path)
        cap, ex, clip, stealth = _classify_imports(seen[key])
        if not cap:
            continue
        base = os.path.basename(key).replace(".exe", "")
        if base in WHITELIST_PROCESSES:
            continue
        odd_place = any(h in key for h in USER_WRITABLE_HINTS)
        # HIGH needs all three classic keylogger traits: capture + a way to
        # ship the data out + running from where installers don't put things.
        if ex and odd_place:
            sev = "HIGH"
        elif odd_place or (ex and stealth):
            sev = "MEDIUM"
        else:
            sev = "LOW"
        detections.append(Detection(
            category="hook", severity=sev,
            name=f"Input-capture capable process: {p['name']} (PID {p['pid']})",
            details=("Imports keystroke-capture APIs"
                     + (" together with network APIs" if ex else "")
                     + (" and runs from a user-writable location" if odd_place else "")),
            evidence=f"{path} | capture={sorted(cap)} net={sorted(ex)[:4]} "
                     f"clip/screen={sorted(clip)} stealth={sorted(stealth)}",
            remediation="Verify the publisher (Get-AuthenticodeSignature) and why it "
                        "needs input hooks. Many games, hotkey tools and remote-desktop "
                        "apps are legitimate; unsigned binaries in AppData are not."))
    return detections


def _scan_linux_input() -> List[Detection]:
    """Linux keyloggers read /dev/input/event* directly (needs root or the
    'input' group) or hijack processes via LD_PRELOAD."""
    detections: List[Detection] = []
    benign = {"xorg", "xwayland", "gnome-shell", "kwin_wayland", "systemd-logind",
              "libinput", "sway", "weston", "mutter", "acpid", "triggerhappy",
              "upowerd", "thermald", "inputplug", "kded5", "kwin_x11"}
    try:
        pids = [d for d in os.listdir("/proc") if d.isdigit()]
    except OSError:
        pids = []
    for pid in pids:
        fd_dir = f"/proc/{pid}/fd"
        try:
            targets = {os.readlink(os.path.join(fd_dir, fd)) for fd in os.listdir(fd_dir)}
            with open(f"/proc/{pid}/comm") as fh:
                comm = fh.read().strip()
        except OSError:
            continue
        inputs = sorted(t for t in targets if t.startswith("/dev/input/event"))
        if inputs and comm.lower() not in benign:
            try:
                exe = os.readlink(f"/proc/{pid}/exe")
            except OSError:
                exe = "?"
            detections.append(Detection(
                category="hook", severity="HIGH" if exe.startswith(("/tmp", "/dev/shm", "/home"))
                else "MEDIUM",
                name=f"Process reading raw input devices: {comm} (PID {pid})",
                details="Direct /dev/input access bypasses X11/Wayland and is the "
                        "standard way Linux keyloggers capture keys.",
                evidence=f"exe={exe} fds={inputs[:4]}",
                remediation="Confirm this is your compositor/input daemon; otherwise kill "
                            "it and check how it gained root or 'input' group access."))
    try:
        with open("/etc/ld.so.preload") as fh:
            content = fh.read().strip()
        if content:
            detections.append(Detection(
                category="hook", severity="HIGH", name="/etc/ld.so.preload is populated",
                details="Libraries listed here load into every dynamically linked process; "
                        "a common rootkit/keylogger injection point.",
                evidence=content[:200],
                remediation="Verify each library's package ownership (dpkg -S / rpm -qf)."))
    except OSError:
        pass
    return detections


# ---------------------------------------------------------------------------
# Suspicious file scanning
# ---------------------------------------------------------------------------

def scan_files(search_path: str = None) -> List[Detection]:
    """
    Scan for files that may contain captured keystrokes.
    Why: Keyloggers write captured data to log files. Finding these files
    can indicate an active or past keylogger infection.
    """
    detections: List[Detection] = []

    if search_path is None:
        if platform.system() == "Windows":
            search_path = os.path.expandvars("%USERPROFILE%")
        else:
            search_path = os.path.expanduser("~")

    if not os.path.exists(search_path):
        return detections

    compiled_patterns = [re.compile(p) for p in SUSPICIOUS_FILE_PATTERNS]
    scanned = 0
    max_scan = 50000  # Limit to prevent excessive scanning

    try:
        for root, dirs, files in os.walk(search_path):
            # Skip system/hidden directories
            dirs[:] = [d for d in dirs if not d.startswith('.') and
                      d.lower() not in {'windows', 'program files', 'program files (x86)',
                                        '$recycle.bin', 'appdata'}]

            for filename in files:
                scanned += 1
                if scanned > max_scan:
                    break

                for pattern in compiled_patterns:
                    if pattern.search(filename):
                        filepath = os.path.join(root, filename)
                        try:
                            size = os.path.getsize(filepath)
                        except OSError:
                            size = 0

                        detections.append(Detection(
                            category="file", severity="MEDIUM",
                            name=f"Suspicious file: {filename}",
                            details=f"File matches keylogger output pattern",
                            evidence=f"Path: {filepath} ({size:,} bytes)",
                            remediation="Inspect this file's contents. If it contains "
                                       "captured keystrokes, identify the source.",
                        ))
                        break

            if scanned > max_scan:
                break

    except PermissionError:
        pass

    return detections


# ---------------------------------------------------------------------------
# Network connection analysis
# ---------------------------------------------------------------------------

def scan_network() -> List[Detection]:
    """
    Check for suspicious network connections that might indicate
    a keylogger phoning home with captured data.
    """
    detections: List[Detection] = []

    try:
        if platform.system() == "Windows":
            result = subprocess.run(
                ["netstat", "-ano"],
                capture_output=True, text=True, timeout=30,
            )
        else:
            result = subprocess.run(
                ["netstat", "-tunap"],
                capture_output=True, text=True, timeout=30,
            )

        established = []
        for line in result.stdout.strip().split('\n'):
            if 'ESTABLISHED' in line or 'LISTEN' in line:
                established.append(line.strip())

        # Check for connections on unusual ports
        suspicious_ports = {4444, 5555, 8888, 9999, 1337, 31337, 12345, 54321}
        for conn in established:
            parts = conn.split()
            for part in parts:
                if ':' in part:
                    try:
                        port = int(part.split(':')[-1])
                        if port in suspicious_ports:
                            detections.append(Detection(
                                category="network", severity="MEDIUM",
                                name=f"Suspicious port connection: {port}",
                                details=f"Connection on commonly used malware port",
                                evidence=conn[:200],
                                remediation="Investigate this connection. Identify the process "
                                           "using this port and verify it's legitimate.",
                            ))
                    except ValueError:
                        pass

    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass

    return detections


# ---------------------------------------------------------------------------
# Full scan orchestrator
# ---------------------------------------------------------------------------

def run_full_scan(scan_type: str = "full", file_path: str = None) -> ScanResult:
    """Run the specified scan type and aggregate results."""
    start = time.perf_counter()
    all_detections: List[Detection] = []

    scan_functions = {
        "process": scan_processes,
        "startup": scan_startup,
        "hooks": scan_keyboard_hooks,
        "files": lambda: scan_files(file_path),
        "network": scan_network,
    }

    if scan_type == "full":
        for name, func in scan_functions.items():
            print(f"  Scanning: {name}...", flush=True)
            all_detections.extend(func())
    elif scan_type in scan_functions:
        print(f"  Scanning: {scan_type}...", flush=True)
        all_detections.extend(scan_functions[scan_type]())

    elapsed = (time.perf_counter() - start) * 1000

    # Build summary
    severity_counts: Dict[str, int] = {}
    category_counts: Dict[str, int] = {}
    for d in all_detections:
        severity_counts[d.severity] = severity_counts.get(d.severity, 0) + 1
        category_counts[d.category] = category_counts.get(d.category, 0) + 1

    return ScanResult(
        scan_type=scan_type,
        platform=f"{platform.system()} {platform.release()}",
        timestamp=datetime.now().isoformat(),
        duration_ms=round(elapsed, 2),
        detections=all_detections,
        summary={
            "total_detections": len(all_detections),
            "by_severity": severity_counts,
            "by_category": category_counts,
            "risk_level": _overall_risk(severity_counts),
        },
    )


def _overall_risk(severity_counts: Dict[str, int]) -> str:
    if severity_counts.get("CRITICAL", 0) > 0:
        return "CRITICAL"
    elif severity_counts.get("HIGH", 0) > 0:
        return "HIGH"
    elif severity_counts.get("MEDIUM", 0) > 0:
        return "MEDIUM"
    elif severity_counts.get("LOW", 0) > 0:
        return "LOW"
    return "CLEAN"


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_report(result: ScanResult) -> None:
    print("\n=== Keylogger Detector ===\n")

    print(f"  Platform : {result.platform}")
    print(f"  Scan Type: {result.scan_type.upper()}")
    print(f"  Time     : {result.timestamp}")
    print(f"  Duration : {result.duration_ms:.0f} ms")
    print()

    risk = result.summary["risk_level"]
    risk_icons = {
        "CRITICAL": "[!]", "HIGH": "[!]", "MEDIUM": "[*]",
        "LOW": "[+]", "CLEAN": "[OK]",
    }
    print(f"  Overall Risk: {risk_icons.get(risk, '[ ]')} {risk}")
    print(f"  Detections  : {result.summary['total_detections']}")

    if result.summary["by_severity"]:
        print(f"  By severity : {result.summary['by_severity']}")
    if result.summary["by_category"]:
        print(f"  By category : {result.summary['by_category']}")
    print()

    if not result.detections:
        print("  [OK] No keylogger indicators detected.\n")
    else:
        for d in result.detections:
            sev_icon = {"CRITICAL": "[!]", "HIGH": "[!]", "MEDIUM": "[*]",
                       "LOW": "[+]", "INFO": "[i]"}.get(d.severity, "[ ]")
            print(f"  {sev_icon} [{d.severity}] {d.name}")
            print(f"    Category   : {d.category}")
            print(f"    Details    : {d.details}")
            print(f"    Evidence   : {d.evidence[:150]}")
            print(f"    Remediation: {d.remediation}")
            print()

    print("  Security Notes:")
    print("    - This tool detects common keylogger indicators, not all keyloggers")
    print("    - Kernel-level rootkits may hide from process listing")
    print("    - Hardware keyloggers cannot be detected by software")
    print("    - Some legitimate software uses keyboard hooks (accessibility, remoting)")
    print("    - Always verify findings manually before taking action")
    print("    - Run with admin/root privileges for comprehensive scanning")
    print("    - Combine with antivirus and EDR for defense-in-depth")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Detect potential keylogger activity on the system",
    )
    parser.add_argument("--scan", default="full",
                        choices=["full", "process", "startup", "hooks", "files", "network"],
                        help="Scan type (default: full)")
    parser.add_argument("--path", help="Path for file scanning (default: user home)")
    parser.add_argument("--output-json", help="Write JSON report to file")

    args = parser.parse_args()

    print("  Starting keylogger detection scan...")
    result = run_full_scan(args.scan, args.path)
    print_report(result)

    if args.output_json:
        with open(args.output_json, "w", encoding="utf-8") as f:
            json.dump(asdict(result), f, indent=2, default=str)
        print(f"  JSON report written to {args.output_json}")


if __name__ == "__main__":
    main()
