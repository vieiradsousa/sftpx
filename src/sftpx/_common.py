"""Types and path helpers shared by the sync and async clients."""

from __future__ import annotations

import hashlib
import os
import posixpath
import random
import secrets
import stat as stat_module
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal

from .errors import TransferError, UnsafePathError

ProgressCallback = Callable[[int, int], object]
ResumeMode = bool | Literal["full", "sample"]

CHUNK = 32768
MAX_DEPTH = 100


@dataclass(frozen=True)
class FileStat:
    """Attributes of a remote path. A field is None when the server did not send it."""

    size: int | None
    mode: int | None
    mtime: float | None
    atime: float | None
    uid: int | None
    gid: int | None

    @property
    def is_dir(self) -> bool:
        return self.mode is not None and stat_module.S_ISDIR(self.mode)

    @property
    def is_file(self) -> bool:
        return self.mode is not None and stat_module.S_ISREG(self.mode)

    @property
    def is_symlink(self) -> bool:
        return self.mode is not None and stat_module.S_ISLNK(self.mode)


@dataclass(frozen=True)
class DirEntry:
    """One directory entry. ``stat`` describes the entry itself, not a symlink's target."""

    name: str
    stat: FileStat


@dataclass(frozen=True)
class TransferResult:
    """What a single-file transfer did.

    ``method`` says how the file reached its final name: ``"posix-rename"``, ``"rename"``
    (nothing was there before), ``"backup-rename"`` (not atomic, see the README),
    ``"direct"`` (``atomic=False``) or ``"local-replace"`` for downloads.
    """

    size: int
    resumed_from: int = 0
    reconnects: int = 0
    method: str = ""
    sha256: str | None = None


@dataclass
class TreeResult:
    """What a recursive transfer did. ``skipped`` holds ``(path, reason)`` pairs."""

    files: list[str] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)


@dataclass(frozen=True)
class RetryPolicy:
    """Exponential backoff for transient connection errors.

    ``attempts`` counts tries in a row that make no progress; 1 disables retrying.
    """

    attempts: int = 3
    base_delay: float = 0.5
    max_delay: float = 15.0

    def __post_init__(self) -> None:
        if self.attempts < 1 or self.base_delay < 0 or self.max_delay < 0:
            raise ValueError("attempts must be >= 1 and delays must not be negative")

    def delay(self, failures: int) -> float:
        """Return the pause after the given number of failures (1-based), with jitter."""
        ceiling = min(self.max_delay, self.base_delay * 2.0 ** min(failures - 1, 30))
        return ceiling * random.uniform(0.5, 1.0)  # noqa: S311 - jitter, not security


def check_name(name: str) -> str:
    """Return a server-supplied file name, or raise if it is not a plain name."""
    bad = name in ("", ".", "..") or "/" in name or "\0" in name
    if os.name == "nt":  # pragma: no cover
        bad = bad or "\\" in name or ":" in name or name.rstrip(" .") != name
    if bad:
        raise UnsafePathError(
            f"the server returned the file name {name!r}, which is not a plain name; "
            "refusing to use it"
        )
    return name


def temp_name(name: str, tag: str, suffix: str) -> str:
    """Return a hidden sibling name for ``name`` that stays within 255 bytes."""
    if len(os.fsencode(name)) > 180:
        name = hashlib.sha256(os.fsencode(name)).hexdigest()[:32]
    return f".{name}.{tag}.{suffix}"


def random_temp(name: str) -> str:
    return temp_name(name, secrets.token_hex(8), "sftpx-tmp")


def resumable_temp(name: str, size: int, version: int) -> str:
    """Return a name that is stable for one version of the source.

    ``version`` is the modification time as precisely as it is known: in nanoseconds for a
    local source, in whole seconds for a remote one, as SFTP sends no more.
    """
    return temp_name(name, f"{size:x}-{version:x}", "sftpx-part")


def remote_sibling(path: str, name: str) -> str:
    return posixpath.join(posixpath.dirname(path), name)


def split_remote_target(path: str) -> str:
    """Return the last component of a remote file path, which must be a real name."""
    name = posixpath.basename(path)
    if name in ("", ".", ".."):
        raise ValueError(f"{path!r} does not name a file")
    return name


def local_target(localpath: str | os.PathLike[str] | None, remotepath: str) -> str:
    """Return the file a download should create, following an existing local symlink."""
    if localpath is None:
        return check_name(posixpath.basename(remotepath))
    target = os.path.realpath(os.fspath(localpath))
    if os.path.isdir(target):
        raise IsADirectoryError(f"{os.fspath(localpath)!r} is a directory; name the target file")
    return target


def safe_subdir(parent: str, name: str) -> str:
    """Create (or accept) a real directory below ``parent``; never go through a symlink."""
    path = os.path.join(parent, check_name(name))
    try:
        os.mkdir(path)
    except FileExistsError:
        if not stat_module.S_ISDIR(os.lstat(path).st_mode):
            raise UnsafePathError(
                f"{path!r} already exists and is a symlink or not a directory; "
                "refusing to write through it"
            ) from None
    return path


def existing_mode(path: str) -> int | None:
    """Return the permission bits of a regular local file, or None."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    return stat_module.S_IMODE(info.st_mode) if stat_module.S_ISREG(info.st_mode) else None


def fsync_dir(path: str) -> None:
    """Persist a rename in a local directory, where the platform allows that."""
    try:
        fd = os.open(path or ".", os.O_RDONLY)
    except OSError:  # pragma: no cover - e.g. Windows
        return
    try:
        os.fsync(fd)
    except OSError:  # pragma: no cover
        pass
    finally:
        os.close(fd)


def check_size(what: str, expected: int, actual: int | None) -> None:
    if actual != expected:
        raise TransferError(f"{what}: expected {expected} bytes but found {actual}")
