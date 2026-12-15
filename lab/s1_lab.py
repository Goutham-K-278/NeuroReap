"""S1 lab v2: capture, demote and EXACTLY restore one process you started (e.g. notepad.exe).

Windows only. The Win32 calls themselves are NOT executed in the authoring session (no Windows);
the control flow (rollback, per-attribute restore, interrupt handling) is tested against a fake
kernel32 in test_s1_lab.py. Usage:  python s1_lab.py <pid>
Pass = the state printed after the restore equals the state printed before.
"""
import ctypes
import sys
from ctypes import wintypes as wt

k32 = ctypes.WinDLL("kernel32", use_last_error=True)

PROCESS_SET_INFORMATION = 0x0200
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROC_INFO_MEMORY_PRIORITY = 0        # PROCESS_INFORMATION_CLASS: ProcessMemoryPriority
PROC_INFO_POWER_THROTTLING = 4       # PROCESS_INFORMATION_CLASS: ProcessPowerThrottling
THROTTLING_CURRENT_VERSION = 1
EXECUTION_SPEED = 0x1
MEMORY_PRIORITY_LOW = 2              # values checked against windows-sys 0.61.2 metadata on 14 Dec 2026


class PowerThrottling(ctypes.Structure):
    _fields_ = [("Version", wt.ULONG), ("ControlMask", wt.ULONG), ("StateMask", wt.ULONG)]


class MemPriority(ctypes.Structure):
    _fields_ = [("MemoryPriority", wt.ULONG)]


k32.OpenProcess.restype = wt.HANDLE
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.CloseHandle.argtypes = [wt.HANDLE]
k32.GetPriorityClass.restype = wt.DWORD
k32.GetPriorityClass.argtypes = [wt.HANDLE]
for _fn in (k32.GetProcessInformation, k32.SetProcessInformation):
    _fn.restype = wt.BOOL
    _fn.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD]


def _ok(result):
    if not result:
        raise ctypes.WinError(ctypes.get_last_error())
    return result


def capture(h):
    """Return (priority class, QoS (control, state), memory priority)."""
    pt, mp = PowerThrottling(THROTTLING_CURRENT_VERSION, 0, 0), MemPriority(0)
    _ok(k32.GetProcessInformation(h, PROC_INFO_POWER_THROTTLING, ctypes.byref(pt), ctypes.sizeof(pt)))
    _ok(k32.GetProcessInformation(h, PROC_INFO_MEMORY_PRIORITY, ctypes.byref(mp), ctypes.sizeof(mp)))
    return (_ok(k32.GetPriorityClass(h)), (pt.ControlMask, pt.StateMask), mp.MemoryPriority)


def _set_qos(h, control, state):
    pt = PowerThrottling(THROTTLING_CURRENT_VERSION, control, state)
    _ok(k32.SetProcessInformation(h, PROC_INFO_POWER_THROTTLING, ctypes.byref(pt), ctypes.sizeof(pt)))


def _set_mem(h, value):
    mp = MemPriority(value)
    _ok(k32.SetProcessInformation(h, PROC_INFO_MEMORY_PRIORITY, ctypes.byref(mp), ctypes.sizeof(mp)))


def restore(h, original, applied, quiet=False):
    """Per-attribute undo (INV-5/INV-6): each attribute is restored only if it still holds the value
    we applied; an attribute someone else changed after us is theirs and is left alone.
    Returns the set of attributes that were restored."""
    cur = capture(h)
    done = set()
    if cur[1] == applied[1]:
        _prio, (control, state), _mem = original
        # control bit clear -> ControlMask 0 -> the system manages power throttling again
        _set_qos(h, control & EXECUTION_SPEED, state & EXECUTION_SPEED)
        done.add("qos")
    elif not quiet:
        print("QoS changed by someone else after we applied ours: NOT restoring it (do not fight)")
    if cur[2] == applied[2]:
        _set_mem(h, original[2])
        done.add("mem")
    elif not quiet:
        print("memory priority changed by someone else after we applied ours: NOT restoring it")
    return done


def demote(h):
    """v2 demotion = explicit EcoQoS + low memory priority. The priority class is NOT touched.
    If anything goes wrong part-way (a failed call, Ctrl+C), exactly what may have been written is undone."""
    before = capture(h)
    would_apply = (before[0], (EXECUTION_SPEED, EXECUTION_SPEED), MEMORY_PRIORITY_LOW)
    try:
        _set_qos(h, EXECUTION_SPEED, EXECUTION_SPEED)
        _set_mem(h, MEMORY_PRIORITY_LOW)
    except BaseException:
        restore(h, before, would_apply, quiet=True)      # per-attribute: only what we actually wrote
        raise
    return capture(h)                # the state WE applied, needed for compare-then-restore


def run(pid, wait=input):
    h = _ok(k32.OpenProcess(PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION, False, pid))
    try:
        before = capture(h)
        print("before :", before)
        applied = None
        try:
            applied = demote(h)
            print("applied:", applied, " (check Task Manager > Details > Status for the efficiency leaf)")
            wait("Press Enter to restore...")
        finally:                      # also runs on Ctrl+C or any error after a successful demote
            if applied is not None:
                restore(h, before, applied)
        after = capture(h)
        print("after  :", after)
        print("PASS" if after == before else "DIFFERS: expected only if another program changed an attribute while we waited")
        return before, after
    finally:
        k32.CloseHandle(h)


if __name__ == "__main__":
    run(int(sys.argv[1]))
