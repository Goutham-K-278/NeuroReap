"""Control-flow tests for s1_lab.py against a FAKE kernel32 (no Windows needed).
They verify rollback, per-attribute restore and interrupt handling, NOT real Win32 behaviour."""
import ctypes, importlib, sys, types, unittest

EXEC = 0x1

class FakeKernel32:
    def __init__(self):
        self.proc = {"prio": 0x20, "ctl": 0, "state": 0, "mem": 5}
        self.fail_on = None            # e.g. ("set", "mem")
        self.calls = 0
        self.after_set = None          # callback fired after a successful set (to inject external writes)
        k = self
        def OpenProcess(access, inherit, pid): return 1234 if pid == 42 else None
        def CloseHandle(h): return 1
        def GetPriorityClass(h): return k.proc["prio"]
        def GetProcessInformation(h, cls, ref, size):
            o = ref._obj
            if cls == 4: o.ControlMask, o.StateMask = k.proc["ctl"], k.proc["state"]
            elif cls == 0: o.MemoryPriority = k.proc["mem"]
            return 1
        def SetProcessInformation(h, cls, ref, size):
            o, kind = ref._obj, ("qos" if cls == 4 else "mem")
            if k.fail_on == ("set", kind): return 0
            if cls == 4: k.proc["ctl"], k.proc["state"] = o.ControlMask, o.StateMask
            else: k.proc["mem"] = o.MemoryPriority
            if k.after_set: k.after_set(kind)
            return 1
        for f in (OpenProcess, CloseHandle, GetPriorityClass, GetProcessInformation, SetProcessInformation):
            setattr(self, f.__name__, f)

def load(fake):
    ctypes.WinDLL = lambda *a, **kw: fake
    ctypes.get_last_error = lambda: 5
    ctypes.WinError = lambda code=None: OSError(code or 5, "fake WinError")
    sys.modules.pop("s1_lab", None)
    return importlib.import_module("s1_lab")

def snap(f): return (f.proc["prio"], (f.proc["ctl"], f.proc["state"]), f.proc["mem"])

class S1(unittest.TestCase):
    def test_normal_run_restores_exactly(self):
        f = FakeKernel32(); lab = load(f); seen = []
        before, after = lab.run(42, wait=lambda msg: seen.append(snap(f)))
        self.assertEqual(before, after)
        self.assertEqual(seen[0], (0x20, (EXEC, EXEC), 2))          # demoted while waiting

    def test_explicit_highqos_original_comes_back_exactly(self):
        f = FakeKernel32(); f.proc.update(ctl=EXEC, state=0, mem=3); lab = load(f)
        before, after = lab.run(42, wait=lambda m: None)
        self.assertEqual(before, after); self.assertEqual(after[1], (EXEC, 0))

    def test_second_call_failure_rolls_back_the_first(self):
        f = FakeKernel32(); lab = load(f); start = snap(f)
        f.fail_on = ("set", "mem")
        with self.assertRaises(OSError):
            lab.run(42, wait=lambda m: None)
        self.assertEqual(snap(f), start, "QoS written before the failure must be undone")

    def test_ctrl_c_at_prompt_restores(self):
        f = FakeKernel32(); lab = load(f); start = snap(f)
        def interrupt(msg): raise KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            lab.run(42, wait=interrupt)
        self.assertEqual(snap(f), start)

    def test_external_memory_write_is_not_overwritten_but_qos_is_restored(self):
        f = FakeKernel32(); lab = load(f); start = snap(f)
        def other_program(msg): f.proc["mem"] = 3                    # app rewrites ONLY its memory priority
        lab.run(42, wait=other_program)
        self.assertEqual(f.proc["mem"], 3, "someone else's value must stay")
        self.assertEqual((f.proc["ctl"], f.proc["state"]), (0, 0), "our EcoQoS must NOT be left on (VE-001)")

if __name__ == "__main__":
    unittest.main(verbosity=2)
