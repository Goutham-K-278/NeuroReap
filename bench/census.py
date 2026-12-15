#!/usr/bin/env python3
"""Hush v2.1 independent orphan-audit census tool (M5, section 10.6).

Captures Windows process scheduling attributes (PriorityClass, EcoQoS
PowerThrottling, MemoryPriority) keyed by (pid, creation_time) so recycled PIDs
never produce false positives, and diffs before/after snapshots to prove zero
orphaned throttled processes after Hush exits or recovers from a crash.

Usage:
  python bench/census.py snapshot --out before.json
  python bench/census.py snapshot --out after.json
  python bench/census.py diff --before before.json --after after.json
"""

from __future__ import annotations

import argparse
import ctypes
import json
import sys
from pathlib import Path
from typing import Any

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TH32CS_SNAPPROCESS = 0x00000002
PROCESS_MEMORY_PRIORITY = 0
PROCESS_POWER_THROTTLING = 4
POWER_THROTTLING_CURRENT_VERSION = 1
POWER_THROTTLING_EXECUTION_SPEED = 0x1


def take_windows_snapshot() -> list[dict[str, Any]]:
    """Enumerates accessible Windows processes and captures their 3 governed attributes."""
    if sys.platform != "win32":
        raise RuntimeError(
            "`census.py snapshot` requires Windows 10/11 (Win32 kernel32 process APIs). "
            "Use `census.py diff` on any platform to compare saved JSON snapshots."
        )

    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    class FILETIME(ctypes.Structure):
        _fields_ = [
            ("dwLowDateTime", wintypes.DWORD),
            ("dwHighDateTime", wintypes.DWORD),
        ]

    class POWER_THROTTLING_STATE(ctypes.Structure):
        _fields_ = [
            ("Version", wintypes.DWORD),
            ("ControlMask", wintypes.DWORD),
            ("StateMask", wintypes.DWORD),
        ]

    class MEMORY_PRIORITY_INFO(ctypes.Structure):
        _fields_ = [("MemoryPriority", wintypes.DWORD)]

    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap in (0, -1, wintypes.HANDLE(-1).value):
        raise OSError(f"CreateToolhelp32Snapshot failed: {ctypes.get_last_error()}")

    records: list[dict[str, Any]] = []
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            pid = int(entry.th32ProcessID)
            if pid > 4:
                handle = kernel32.OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION, False, pid
                )
                if handle:
                    try:
                        c_ft, e_ft, k_ft, u_ft = (
                            FILETIME(),
                            FILETIME(),
                            FILETIME(),
                            FILETIME(),
                        )
                        if kernel32.GetProcessTimes(
                            handle,
                            ctypes.byref(c_ft),
                            ctypes.byref(e_ft),
                            ctypes.byref(k_ft),
                            ctypes.byref(u_ft),
                        ):
                            ctime = (c_ft.dwHighDateTime << 32) | c_ft.dwLowDateTime
                            prio = int(kernel32.GetPriorityClass(handle))
                            pt = POWER_THROTTLING_STATE(
                                Version=POWER_THROTTLING_CURRENT_VERSION,
                                ControlMask=0,
                                StateMask=0,
                            )
                            pt_ok = kernel32.GetProcessInformation(
                                handle,
                                PROCESS_POWER_THROTTLING,
                                ctypes.byref(pt),
                                ctypes.sizeof(pt),
                            )
                            mp = MEMORY_PRIORITY_INFO(MemoryPriority=0)
                            mp_ok = kernel32.GetProcessInformation(
                                handle,
                                PROCESS_MEMORY_PRIORITY,
                                ctypes.byref(mp),
                                ctypes.sizeof(mp),
                            )
                            if prio != 0 and pt_ok and mp_ok:
                                records.append(
                                    {
                                        "pid": pid,
                                        "ctime": ctime,
                                        "image": entry.szExeFile.lower(),
                                        "priority": prio,
                                        "qos_control": int(
                                            pt.ControlMask
                                            & POWER_THROTTLING_EXECUTION_SPEED
                                        ),
                                        "qos_state": int(
                                            pt.StateMask
                                            & POWER_THROTTLING_EXECUTION_SPEED
                                        ),
                                        "memory_priority": int(mp.MemoryPriority),
                                    }
                                )
                    finally:
                        kernel32.CloseHandle(handle)
            ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snap)

    return records


def diff_snapshots(
    before: list[dict[str, Any]], after: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Returns surviving processes (same pid + ctime) whose governed attributes drifted."""
    before_map = {(int(r["pid"]), int(r["ctime"])): r for r in before}
    drifts: list[dict[str, Any]] = []

    for cur in after:
        key = (int(cur["pid"]), int(cur["ctime"]))
        orig = before_map.get(key)
        if orig is None:
            continue

        changed: dict[str, list[Any]] = {}
        for field in ("priority", "qos_control", "qos_state", "memory_priority"):
            if orig.get(field) != cur.get(field):
                changed[field] = [orig.get(field), cur.get(field)]

        if changed:
            drifts.append(
                {
                    "pid": cur["pid"],
                    "ctime": cur["ctime"],
                    "image": cur.get("image", ""),
                    "changed": changed,
                }
            )

    return drifts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Hush v2.1 independent orphan-audit census tool (M5)."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_snap = sub.add_parser("snapshot", help="Capture live Windows process attributes.")
    p_snap.add_argument("--out", required=True, type=Path, help="Output JSON path.")

    p_diff = sub.add_parser(
        "diff", help="Compare before/after snapshots for orphaned attribute drift."
    )
    p_diff.add_argument("--before", required=True, type=Path)
    p_diff.add_argument("--after", required=True, type=Path)

    args = parser.parse_args(argv)

    if args.cmd == "snapshot":
        try:
            records = take_windows_snapshot()
        except Exception as exc:  # noqa: BLE001
            print(f"error: {exc}", file=sys.stderr)
            return 2
        args.out.write_text(json.dumps(records, indent=2), encoding="utf-8")
        print(f"Captured {len(records)} accessible processes to {args.out}")
        return 0

    before = json.loads(args.before.read_text(encoding="utf-8"))
    after = json.loads(args.after.read_text(encoding="utf-8"))
    drifts = diff_snapshots(before, after)

    if not drifts:
        print("M5 ORPHAN AUDIT: PASS (0 drifted processes)")
        return 0

    print(f"M5 ORPHAN AUDIT: FAIL ({len(drifts)} drifted process(es))", file=sys.stderr)
    for item in drifts:
        print(
            f"  pid={item['pid']} ({item['image']}): {item['changed']}",
            file=sys.stderr,
        )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
