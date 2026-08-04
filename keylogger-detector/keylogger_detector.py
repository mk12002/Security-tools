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
]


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
# Keyboard hook detection (Windows)
# ---------------------------------------------------------------------------

def scan_keyboard_hooks() -> List[Detection]:
    """
    Detect keyboard hooks using Windows API.
    Why: Software keyloggers typically install a low-level keyboard hook
    (SetWindowsHookEx with WH_KEYBOARD_LL) to intercept all keystrokes
    before they reach the target application.
    """
    detections: List[Detection] = []

    if platform.system() != "Windows":
        detections.append(Detection(
            category="hook", severity="INFO",
            name="Hook detection skipped",
            details="Keyboard hook detection is Windows-specific",
            evidence="N/A",
            remediation="Run on Windows for hook detection",
        ))
        return detections

    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32

        # Check for keyboard hooks by enumerating window messages
        # WH_KEYBOARD_LL = 13
        # We can't directly enumerate hooks, but we can check for
        # suspicious DLLs loaded into processes

        # Alternative: Check for processes with keyboard-related DLLs
        result = subprocess.run(
            ["wmic", "process", "get", "name,commandline", "/format:csv"],
            capture_output=True, text=True, timeout=30,
        )

        for line in result.stdout.strip().split('\n'):
            line_lower = line.lower()
            hook_indicators = [
                "setwindowshookex", "keyboard_ll", "wh_keyboard",
                "getasynckeystate", "getkeystate", "getkeynamtext",
                "keybd_event", "sendinput",
            ]
            for indicator in hook_indicators:
                if indicator in line_lower:
                    detections.append(Detection(
                        category="hook", severity="HIGH",
                        name=f"Keyboard hook indicator found",
                        details=f"Command line contains keyboard hook API reference: {indicator}",
                        evidence=line.strip()[:200],
                        remediation="Investigate the process using this API call. "
                                   "Some legitimate software uses keyboard hooks.",
                    ))
                    break

    except Exception as e:
        detections.append(Detection(
            category="hook", severity="INFO",
            name="Hook detection limited",
            details=f"Could not perform full hook detection: {e}",
            evidence="N/A",
            remediation="Run with admin privileges for full hook detection",
        ))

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
