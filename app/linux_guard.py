"""Linux worker confinement, before scanner imports. No unconfined fallback.

CPython 3.12, Linux aarch64/x86_64. Constants: Linux v6.12 uapi
landlock.h, asm-generic/unistd.h, libseccomp 2.5.5 seccomp.h.
"""

import ctypes as C
import errno
import os
from pathlib import Path
import platform
import sys

CREATE, ADD, RESTRICT = 444, 445, 446
READ_FILE, READ_DIR = 1 << 2, 1 << 3
ALLOW, DENY = 0x7FFF0000, 0x00050000 | errno.EPERM


class PathBeneath(C.Structure):
    _pack_ = 1
    _fields_ = [("access", C.c_uint64), ("fd", C.c_int32)]


def check(value):
    if value < 0:
        raise OSError(C.get_errno(), "Linux confinement failed")
    return value


def filesystem(lib, selected):
    abi = check(lib.syscall(CREATE, None, 0, 1))
    if abi < 3:
        raise OSError("Landlock ABI 3 or newer required")
    # Handle all FS rights through TRUNCATE, plus IOCTL_DEV since ABI 5.
    rights = C.c_uint64((1 << (16 if abi >= 5 else 15)) - 1)
    rules = check(lib.syscall(CREATE, C.byref(rights), C.sizeof(rights), 0))
    try:
        for path in selected:
            fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            try:
                access = READ_FILE | READ_DIR if path.is_dir() else READ_FILE
                entry = PathBeneath(access, fd)
                check(lib.syscall(ADD, rules, 1, C.byref(entry), 0))
            finally:
                os.close(fd)
        check(lib.syscall(RESTRICT, rules, 0))
    finally:
        os.close(rules)


def filter_syscalls(sec):
    sec.seccomp_init.argtypes = [C.c_uint32]
    sec.seccomp_init.restype = C.c_void_p
    sec.seccomp_syscall_resolve_name.argtypes = [C.c_char_p]
    sec.seccomp_rule_add.argtypes = [C.c_void_p, C.c_uint32, C.c_int, C.c_uint]
    sec.seccomp_load.argtypes = [C.c_void_p]
    sec.seccomp_release.argtypes = [C.c_void_p]
    sec.seccomp_release.restype = None
    ctx = sec.seccomp_init(ALLOW)
    if not ctx:
        raise OSError("seccomp initialization failed")
    names = """
        socket socketpair bind connect listen accept accept4 sendto sendmsg sendmmsg
        clone clone3 execve execveat unshare setns ptrace process_vm_writev
        process_vm_readv pidfd_getfd mount umount2 io_uring_setup io_uring_enter
        io_uring_register open_by_handle_at fchmod fchmodat fchmodat2 fchown fchownat
        setxattr lsetxattr fsetxattr removexattr lremovexattr fremovexattr
        utimensat kill tkill tgkill
    """.split()
    if platform.machine() == "x86_64":
        names.extend("fork vfork chmod chown lchown utime utimes futimesat".split())
    try:
        for name in names:
            number = sec.seccomp_syscall_resolve_name(name.encode("ascii"))
            if number < 0 or sec.seccomp_rule_add(ctx, DENY, number, 0) != 0:
                raise OSError("seccomp rule unavailable: " + name)
        if sec.seccomp_load(ctx) != 0:
            raise OSError("seccomp activation failed")
    finally:
        sec.seccomp_release(ctx)


def restrict(target, worker, rules):
    if sys.platform != "linux" or platform.machine() not in ("aarch64", "x86_64"):
        raise OSError("unsupported Linux ABI")
    lib = C.CDLL(None, use_errno=True)
    lib.syscall.restype = C.c_long
    sec = C.CDLL("libseccomp.so.2")
    check(lib.prctl(38, 1, 0, 0, 0))  # PR_SET_NO_NEW_PRIVS
    resources = [
        Path(target),
        Path(worker),
        Path(rules),
        Path(sys.executable).resolve(),
        Path(sys.prefix),
        Path(os.__file__).resolve().parent,
    ]
    resources.extend(
        p.resolve()
        for p in map(
            Path,
            (
                "/lib",
                "/lib64",
                "/usr/lib",
                "/usr/lib64",
                "/etc/ld.so.cache",
                "/usr/share/zoneinfo",
                "/etc/localtime",
                "/dev/null",
                "/dev/urandom",
            ),
        )
        if p.exists()
    )
    filesystem(lib, resources)
    filter_syscalls(sec)
