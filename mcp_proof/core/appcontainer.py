"""Start a process inside a Windows AppContainer, using only the standard library.

Why AppContainer: the kernel denies it every file and every network connection
that was not explicitly granted. A plain subprocess in a temp directory only asks
the target to behave, which is no use against a server we suspect is hostile.

This module holds the raw Windows calls and no policy. What the jailed process
may see is decided in sandbox.py.
"""

from __future__ import annotations

import ctypes
import msvcrt
import os
import subprocess
from ctypes import wintypes

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
userenv = ctypes.WinDLL("userenv", use_last_error=True)

EXTENDED_STARTUPINFO_PRESENT = 0x00080000
CREATE_UNICODE_ENVIRONMENT = 0x00000400
CREATE_NO_WINDOW = 0x08000000
STARTF_USESTDHANDLES = 0x00000100

ATTRIBUTE_HANDLE_LIST = 0x00020002
ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009
ATTRIBUTE_JOB_LIST = 0x0002000D

JOB_BASIC_ACCOUNTING_INFORMATION = 1
JOB_BASIC_UI_RESTRICTIONS = 4
JOB_EXTENDED_LIMIT_INFORMATION = 9
JOB_LIMIT_ACTIVE_PROCESS = 0x00000008
JOB_LIMIT_PRIORITY_CLASS = 0x00000020
JOB_LIMIT_JOB_MEMORY = 0x00000200
JOB_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400
JOB_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JOB_UI_LIMIT_ALL = 0x000000FF
BELOW_NORMAL_PRIORITY_CLASS = 0x00004000

WAIT_OBJECT_0 = 0


class SecurityCapabilities(ctypes.Structure):
    _fields_ = [
        ("AppContainerSid", ctypes.c_void_p),
        ("Capabilities", ctypes.c_void_p),
        ("CapabilityCount", wintypes.DWORD),
        ("Reserved", wintypes.DWORD),
    ]


class StartupInfo(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class StartupInfoEx(ctypes.Structure):
    _fields_ = [("StartupInfo", StartupInfo), ("lpAttributeList", ctypes.c_void_p)]


class ProcessInformation(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


class JobBasicLimits(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", wintypes.LARGE_INTEGER),
        ("PerJobUserTimeLimit", wintypes.LARGE_INTEGER),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class JobExtendedLimits(ctypes.Structure):
    _fields_ = [
        ("Basic", JobBasicLimits),
        ("IoCounters", ctypes.c_ulonglong * 6),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class JobAccounting(ctypes.Structure):
    _fields_ = [
        ("TotalUserTime", wintypes.LARGE_INTEGER),
        ("TotalKernelTime", wintypes.LARGE_INTEGER),
        ("ThisPeriodTotalUserTime", wintypes.LARGE_INTEGER),
        ("ThisPeriodTotalKernelTime", wintypes.LARGE_INTEGER),
        ("TotalPageFaultCount", wintypes.DWORD),
        ("TotalProcesses", wintypes.DWORD),
        ("ActiveProcesses", wintypes.DWORD),
        ("TotalTerminatedProcesses", wintypes.DWORD),
    ]


# Without explicit signatures ctypes passes 64-bit handles and pointers as 32-bit
# ints, which works until an address happens to be high and then corrupts memory.
def _declare(library, name, restype, *argtypes):
    function = getattr(library, name)
    function.restype = restype
    function.argtypes = argtypes
    return function


_CloseHandle = _declare(kernel32, "CloseHandle", wintypes.BOOL, wintypes.HANDLE)
_LocalFree = _declare(kernel32, "LocalFree", ctypes.c_void_p, ctypes.c_void_p)
_FreeSid = _declare(advapi32, "FreeSid", ctypes.c_void_p, ctypes.c_void_p)
_CreateProfile = _declare(
    userenv, "CreateAppContainerProfile", ctypes.c_long,
    wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR,
    ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
)
_DeleteProfile = _declare(
    userenv, "DeleteAppContainerProfile", ctypes.c_long, wintypes.LPCWSTR
)
_SidToString = _declare(
    advapi32, "ConvertSidToStringSidW", wintypes.BOOL,
    ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
)
_CreateJobObject = _declare(
    kernel32, "CreateJobObjectW", wintypes.HANDLE, ctypes.c_void_p, wintypes.LPCWSTR
)
_SetInformationJobObject = _declare(
    kernel32, "SetInformationJobObject", wintypes.BOOL,
    wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
)
_QueryInformationJobObject = _declare(
    kernel32, "QueryInformationJobObject", wintypes.BOOL,
    wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p,
)
_TerminateJobObject = _declare(
    kernel32, "TerminateJobObject", wintypes.BOOL, wintypes.HANDLE, wintypes.UINT
)
_InitializeAttributes = _declare(
    kernel32, "InitializeProcThreadAttributeList", wintypes.BOOL,
    ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.c_size_t),
)
_UpdateAttribute = _declare(
    kernel32, "UpdateProcThreadAttribute", wintypes.BOOL,
    ctypes.c_void_p, wintypes.DWORD, ctypes.c_size_t, ctypes.c_void_p,
    ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p,
)
_DeleteAttributes = _declare(
    kernel32, "DeleteProcThreadAttributeList", None, ctypes.c_void_p
)
_CreateProcess = _declare(
    kernel32, "CreateProcessW", wintypes.BOOL,
    wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
    wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
    ctypes.c_void_p, ctypes.POINTER(ProcessInformation),
)
_WaitForSingleObject = _declare(
    kernel32, "WaitForSingleObject", wintypes.DWORD, wintypes.HANDLE, wintypes.DWORD
)
_GetExitCodeProcess = _declare(
    kernel32, "GetExitCodeProcess", wintypes.BOOL,
    wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD),
)


def _check(succeeded):
    if not succeeded:
        raise ctypes.WinError(ctypes.get_last_error())


class ContainerIdentity:
    """The security identifier that file permissions are granted to.

    Windows will not start a container without a registered profile, so one is
    created per run and deleted by close(). A fresh name each time means one
    target can never reach files that were granted to another.
    """

    def __init__(self, name: str):
        self.name = name
        self.pointer = ctypes.c_void_p()
        result = _CreateProfile(name, name, name, None, 0, ctypes.byref(self.pointer))
        if result != 0:
            raise OSError(
                f"could not create an AppContainer profile ({result & 0xFFFFFFFF:#x})"
            )
        try:
            text = ctypes.c_void_p()
            _check(_SidToString(self.pointer, ctypes.byref(text)))
            self.sid = ctypes.wstring_at(text.value)
            _LocalFree(text)
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.pointer:
            _FreeSid(self.pointer)
            self.pointer = ctypes.c_void_p()
            _DeleteProfile(self.name)


def _create_limited_job(memory_bytes: int, max_processes: int):
    job = _CreateJobObject(None, None)
    _check(job)
    try:
        limits = JobExtendedLimits()
        limits.Basic.LimitFlags = (
            JOB_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_LIMIT_JOB_MEMORY
            | JOB_LIMIT_ACTIVE_PROCESS
            | JOB_LIMIT_PRIORITY_CLASS
            | JOB_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        )
        limits.Basic.ActiveProcessLimit = max_processes
        limits.Basic.PriorityClass = BELOW_NORMAL_PRIORITY_CLASS
        limits.JobMemoryLimit = memory_bytes
        _check(_SetInformationJobObject(
            job, JOB_EXTENDED_LIMIT_INFORMATION, ctypes.byref(limits), ctypes.sizeof(limits)
        ))
        # Files and network are covered by the container; the clipboard is not.
        ui_limits = wintypes.DWORD(JOB_UI_LIMIT_ALL)
        _check(_SetInformationJobObject(
            job, JOB_BASIC_UI_RESTRICTIONS, ctypes.byref(ui_limits), ctypes.sizeof(ui_limits)
        ))
    except BaseException:
        _CloseHandle(job)
        raise
    return job


def _environment_block(environment: dict[str, str]):
    for name, value in environment.items():
        if "\0" in name or "\0" in value or "=" in name or not name:
            raise ValueError(f"invalid environment variable: {name!r}")
    entries = sorted(environment.items(), key=lambda item: item[0].upper())
    text = "".join(f"{name}={value}\0" for name, value in entries) + "\0"
    # Left to size itself: some characters take two of Windows' units, not one.
    return ctypes.create_unicode_buffer(text)


class JailedProcess:
    """A running AppContainer process with binary pipes for its standard streams."""

    def __init__(
        self,
        identity: ContainerIdentity,
        command: list[str],
        cwd: str,
        environment: dict[str, str],
        memory_bytes: int,
        max_processes: int,
    ):
        self._process = None
        self._job = None
        child_in, our_in = os.pipe()
        our_out, child_out = os.pipe()
        our_err, child_err = os.pipe()
        self.stdin = os.fdopen(our_in, "wb", buffering=0)
        self.stdout = os.fdopen(our_out, "rb")
        self.stderr = os.fdopen(our_err, "rb")
        child_ends = (child_in, child_out, child_err)
        try:
            self._job = _create_limited_job(memory_bytes, max_processes)
            self._start(identity, command, cwd, environment, child_ends)
        except BaseException:
            self._close_streams()
            if self._job:
                _CloseHandle(self._job)
                self._job = None
            raise
        finally:
            for descriptor in child_ends:
                os.close(descriptor)

    def _start(self, identity, command, cwd, environment, child_ends):
        for descriptor in child_ends:
            os.set_inheritable(descriptor, True)
        handles = (wintypes.HANDLE * 3)(*(msvcrt.get_osfhandle(fd) for fd in child_ends))
        jobs = (wintypes.HANDLE * 1)(self._job)
        # Zero capabilities is what blocks the network: internet access is itself
        # a capability that a container has to be given.
        capabilities = SecurityCapabilities(identity.pointer, None, 0, 0)

        # The job is attached at creation, not afterwards, so there is no moment
        # in which the target runs without its limits. The handle list stops the
        # target inheriting any other handle this process has open.
        attributes = (
            (ATTRIBUTE_SECURITY_CAPABILITIES, capabilities),
            (ATTRIBUTE_HANDLE_LIST, handles),
            (ATTRIBUTE_JOB_LIST, jobs),
        )
        size = ctypes.c_size_t()
        _InitializeAttributes(None, len(attributes), 0, ctypes.byref(size))
        buffer = ctypes.create_string_buffer(size.value)
        _check(_InitializeAttributes(buffer, len(attributes), 0, ctypes.byref(size)))
        try:
            for key, value in attributes:
                _check(_UpdateAttribute(
                    buffer, 0, key, ctypes.byref(value), ctypes.sizeof(value), None, None
                ))
            startup = StartupInfoEx()
            startup.StartupInfo.cb = ctypes.sizeof(startup)
            startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES
            startup.StartupInfo.hStdInput = handles[0]
            startup.StartupInfo.hStdOutput = handles[1]
            startup.StartupInfo.hStdError = handles[2]
            startup.lpAttributeList = ctypes.cast(buffer, ctypes.c_void_p)
            information = ProcessInformation()
            _check(_CreateProcess(
                command[0],
                ctypes.create_unicode_buffer(subprocess.list2cmdline(command)),
                None, None, True,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
                _environment_block(environment), cwd,
                ctypes.byref(startup), ctypes.byref(information),
            ))
        finally:
            _DeleteAttributes(buffer)
        _CloseHandle(information.hThread)
        self._process = information.hProcess

    def wait(self, timeout: float) -> int | None:
        """Return the exit code, or None if the process outlives the timeout."""
        if _WaitForSingleObject(self._process, int(timeout * 1000)) != WAIT_OBJECT_0:
            return None
        code = wintypes.DWORD()
        _check(_GetExitCodeProcess(self._process, ctypes.byref(code)))
        return code.value

    def count_running(self) -> int:
        """Count this process and everything it has started that is still alive."""
        accounting = JobAccounting()
        _check(_QueryInformationJobObject(
            self._job, JOB_BASIC_ACCOUNTING_INFORMATION,
            ctypes.byref(accounting), ctypes.sizeof(accounting), None,
        ))
        return accounting.ActiveProcesses

    def _close_streams(self):
        for stream in (self.stdin, self.stdout, self.stderr):
            try:
                stream.close()
            except OSError:
                pass

    def close(self):
        """Kill the whole process tree, including anything the target spawned."""
        if self._job is None:
            return
        _TerminateJobObject(self._job, 1)
        # Files in the sandbox stay locked until the process is really gone.
        _WaitForSingleObject(self._process, 5000)
        _CloseHandle(self._process)
        _CloseHandle(self._job)
        self._job = self._process = None
        self._close_streams()
