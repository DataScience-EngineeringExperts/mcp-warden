"""Measure and launch a self-contained Linux stdio Python zipapp."""

from __future__ import annotations

import hashlib
import os
import stat
import sys
import zipfile
from contextlib import ExitStack
from typing import BinaryIO

import anyio

from .decision_models import DIGEST_RE

MAX_ARCHIVE_BYTES = 32 * 1024 * 1024
# Require zipimport in the child. Running an arbitrary path directly also
# permits CPython's plain-script fallback when its importer rejects an archive.
_RUN_ARCHIVE = """import runpy, sys, zipimport
path = sys.argv[1]
sys.argv = [path]
zipimport.zipimporter(path)
runpy.run_path(path, run_name="__main__")
"""
_SUPERVISED_RUN_ARCHIVE = """import os, runpy, sys, zipimport
path, expected_uid, expected_gid = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
if os.getresuid() != (expected_uid, expected_uid, expected_uid): raise SystemExit(126)
if os.getresgid() != (expected_gid, expected_gid, expected_gid): raise SystemExit(126)
if os.getgroups(): raise SystemExit(126)
status = dict(line.split(':', 1) for line in open('/proc/self/status') if ':' in line)
if status.get('NoNewPrivs', '').strip() != '1': raise SystemExit(126)
if any(int(status.get(key, '1').strip(), 16) for key in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb')): raise SystemExit(126)
sys.argv = [path]
zipimport.zipimporter(path)
runpy.run_path(path, run_name='__main__')
"""


class ZipappError(ValueError):
    """A code-only admission failure, safe to report on the guard's stderr."""


def measured_archive(path: str, pin: str) -> BinaryIO:
    """Return an owned, sealed snapshot positioned at zero, or refuse admission."""
    snapshot, _ = _measured_archive_and_digest(path, pin)
    return snapshot


def _measured_archive_and_digest(path: str, pin: str) -> tuple[BinaryIO, str]:
    if (sys.platform != "linux" or not os.path.isabs(path)
            or not isinstance(pin, str) or not DIGEST_RE.fullmatch(pin)):
        raise ZipappError("ZIPAPP-PROFILE")

    import fcntl

    try:
        with ExitStack() as owned:
            # O_PATH lets us reject special files before opening them for I/O.
            source_fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            owned.callback(os.close, source_fd)
            info = os.fstat(source_fd)
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_ARCHIVE_BYTES:
                raise ZipappError("ZIPAPP-SOURCE")
            source = owned.enter_context(open(f"/proc/self/fd/{source_fd}", "rb"))
            fd = os.memfd_create("warden-stdio", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            snapshot = owned.enter_context(os.fdopen(fd, "w+b"))
            remaining = info.st_size
            while remaining:
                chunk = source.read(min(remaining, 128 * 1024))
                if not chunk:
                    raise ZipappError("ZIPAPP-SOURCE")
                snapshot.write(chunk)
                remaining -= len(chunk)
            if source.read(1):
                raise ZipappError("ZIPAPP-SOURCE")
            snapshot.flush()
            seals = (fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK
                     | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL)
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
            snapshot.seek(0)
            digest = "sha256:" + hashlib.file_digest(snapshot, "sha256").hexdigest()
            if digest != pin:
                raise ZipappError("ZIPAPP-DRIFT")
            with zipfile.ZipFile(snapshot) as archive:
                archive.getinfo("__main__.py")
            return open(f"/proc/self/fd/{fd}", "rb"), digest
    except (AttributeError, OSError, KeyError, zipfile.BadZipFile, UnicodeError, NotImplementedError):
        raise ZipappError("ZIPAPP-UNAVAILABLE") from None


async def open_measured_zipapp(command: str, args: list[str], pin: str, **process_options):
    process, _ = await launch_measured_zipapp(command, args, pin, **process_options)
    return process


async def launch_measured_zipapp(command: str, args: list[str], pin: str, **process_options):
    """Return the started child and the digest computed from its sealed descriptor."""
    if args:
        raise ZipappError("ZIPAPP-PROFILE")
    snapshot, digest = await anyio.to_thread.run_sync(_measured_archive_and_digest, command, pin)
    with snapshot:
        fd = snapshot.fileno()
        try:
            process = await anyio.open_process(
                [sys.executable, "-I", "-S", "-B", "-c", _RUN_ARCHIVE, f"/proc/self/fd/{fd}"],
                pass_fds=(fd,), env={}, cwd="/", **process_options,
            )
            return process, digest
        except OSError:
            raise ZipappError("ZIPAPP-UNAVAILABLE") from None


def supervised_identity() -> tuple[int, int]:
    """Require a no-capability recorder that can spawn one lower-privilege tool."""
    if sys.platform != "linux":
        raise ZipappError("SUPERVISED-PROFILE")
    try:
        tool_uid, recorder_uid, saved_uid = os.getresuid()
        tool_gid, recorder_gid, saved_gid = os.getresgid()
        status = _linux_status()
        valid = (
            recorder_uid == saved_uid and recorder_gid == saved_gid
            and tool_uid != recorder_uid and tool_gid != recorder_gid
            and 0 not in {tool_uid, recorder_uid, tool_gid, recorder_gid}
            and not os.getgroups() and status["NoNewPrivs"].strip() == "1"
            and not any(int(status[name].strip(), 16) for name in ("CapInh", "CapPrm", "CapEff", "CapAmb"))
        )
    except (KeyError, OSError, ValueError):
        valid = False
    if not valid:
        raise ZipappError("SUPERVISED-PROFILE")
    return tool_uid, tool_gid


def _linux_status() -> dict[str, str]:
    """Read just the kernel identity/capability attestation used for launch."""
    with open("/proc/self/status") as stream:
        return dict(line.split(":", 1) for line in stream if ":" in line)


async def launch_supervised_zipapp(
    command: str,
    args: list[str],
    pin: str,
    *,
    tool_uid: int,
    tool_gid: int,
    on_measured,
    **process_options,
):
    """Measure before authorizing, then execute archive code only as the tool UID."""
    if args:
        raise ZipappError("SUPERVISED-PROFILE")
    snapshot, digest = await anyio.to_thread.run_sync(_measured_archive_and_digest, command, pin)
    with snapshot:
        ticket = on_measured(digest)
        fd = snapshot.fileno()
        try:
            process = await anyio.open_process(
                [
                    sys.executable, "-I", "-S", "-B", "-c", _SUPERVISED_RUN_ARCHIVE,
                    f"/proc/self/fd/{fd}", str(tool_uid), str(tool_gid),
                ],
                pass_fds=(fd,), env={}, cwd="/", user=tool_uid, group=tool_gid, **process_options,
            )
            return process, digest, ticket
        except OSError:
            raise ZipappError("SUPERVISED-UNAVAILABLE") from None
