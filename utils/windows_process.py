import ctypes
from ctypes import wintypes

_KERNEL = ctypes.WinDLL("kernel32", use_last_error=True)
_SUSPEND = ctypes.WinDLL("ntdll").NtSuspendProcess
_SUSPEND.argtypes = [wintypes.HANDLE]
_SUSPEND.restype = wintypes.LONG

_TH32CS_SNAPPROCESS = 0x00000002
_PROCESS_TERMINATE = 0x0001
_PROCESS_SUSPEND_RESUME = 0x0800
_INVALID_HANDLE = ctypes.c_void_p(-1).value


class _ProcessEntry(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD), ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG), ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260),
    ]


_KERNEL.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
_KERNEL.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
_KERNEL.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ProcessEntry)]
_KERNEL.Process32FirstW.restype = wintypes.BOOL
_KERNEL.Process32NextW.argtypes = _KERNEL.Process32FirstW.argtypes
_KERNEL.Process32NextW.restype = wintypes.BOOL
_KERNEL.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_KERNEL.OpenProcess.restype = wintypes.HANDLE
_KERNEL.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
_KERNEL.TerminateProcess.restype = wintypes.BOOL
_KERNEL.CloseHandle.argtypes = [wintypes.HANDLE]
_KERNEL.CloseHandle.restype = wintypes.BOOL


def _process_parents():
    snapshot = _KERNEL.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if snapshot in (None, _INVALID_HANDLE):
        return None
    entry = _ProcessEntry()
    entry.dwSize = ctypes.sizeof(entry)
    parents = {}
    try:
        found = _KERNEL.Process32FirstW(snapshot, ctypes.byref(entry))
        while found:
            parents[int(entry.th32ProcessID)] = int(entry.th32ParentProcessID)
            found = _KERNEL.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        _KERNEL.CloseHandle(snapshot)
    return parents


def stop_children(process):
    """Stop owned descendants when the host already confines the launcher to another job."""
    _SUSPEND(int(process._handle))
    descendants = {process.pid}
    handles = []
    complete = True
    try:
        for _ in range(5):
            parents = _process_parents()
            if parents is None:
                return False
            new_children = []
            while True:
                next_generation = [pid for pid, parent in parents.items() if parent in descendants and pid not in descendants]
                if not next_generation:
                    break
                descendants.update(next_generation)
                new_children.extend(next_generation)
            if not new_children:
                break
            for pid in new_children:
                handle = _KERNEL.OpenProcess(_PROCESS_TERMINATE | _PROCESS_SUSPEND_RESUME, False, pid)
                if not handle:
                    handle = _KERNEL.OpenProcess(_PROCESS_TERMINATE, False, pid)
                if handle:
                    handles.append(handle)
                    _SUSPEND(handle)
                else:
                    complete = False
        for handle in reversed(handles):
            if not _KERNEL.TerminateProcess(handle, 1):
                complete = False
        return complete
    finally:
        for handle in handles:
            _KERNEL.CloseHandle(handle)
