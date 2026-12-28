"""Synchronous SFTP client."""

from __future__ import annotations

import getpass
import hashlib
import logging
import os
import posixpath
import stat as stat_module
import time
import warnings
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from types import TracebackType
from typing import IO, Any, TypeVar

import paramiko
from paramiko.sftp import SFTPError

from ._common import (
    CHUNK,
    MAX_DEPTH,
    DirEntry,
    FileStat,
    ProgressCallback,
    ResumeMode,
    RetryPolicy,
    TransferResult,
    TreeResult,
    check_name,
    check_size,
    existing_mode,
    fsync_dir,
    local_target,
    random_temp,
    remote_sibling,
    resumable_temp,
    safe_subdir,
    split_remote_target,
)
from ._connect import ConnectParams, load_private_key, open_transport
from ._wire import WireClient, read_range, status_code
from .errors import (
    ChecksumMismatchError,
    ConnectError,
    ConnectionLostError,
    InsecureHostKeyWarning,
    SftpxError,
    TransferError,
    UnsafePathError,
)
from .hostkeys import HostKeyPolicy, KnownHosts, KnownHostsArg, NoVerification

log = logging.getLogger("sftpx")
T = TypeVar("T")
StrPath = str | os.PathLike[str]

# How often an upload waits until the server has acknowledged every byte sent so far.
_CHECKPOINT = 16 * 1024 * 1024
_SAMPLES = 16


@dataclass
class _Upload:
    """Progress of one upload, kept across reconnects."""

    target: str = ""
    part: str = ""
    opened: bool = False
    acked: int = 0
    resumed_from: int = 0
    renaming: bool = False
    backup: str = ""
    sha256: str | None = None


@dataclass
class _Download:
    """Progress of one download, kept across reconnects."""

    written: int = 0
    identity: tuple[int | None, float | None] | None = None
    part: str = ""
    handle: IO[bytes] | None = None
    resumed_from: int = 0


class SFTPClient:
    """A connected SFTP session. Use it as a context manager.

    The constructor connects. The server's host key is checked against known_hosts before
    any credential is sent. Instances are not safe for use from several threads at once.

    :param key_file: private key path (Ed25519, ECDSA or RSA); ``passphrase`` decrypts it.
    :param pkey: an already loaded paramiko key, as an alternative to ``key_file``.
    :param agent: use ssh-agent. Defaults to doing so only if no other credential is given.
    :param known_hosts: one or more files; the default is the OpenSSH user and system files.
    :param insecure_disable_host_key_verification: accept ANY server key. Whoever controls
        the network can then read and alter everything, including the password.
    :param timeout: seconds to wait for a server response before treating the connection as
        lost; None waits forever.
    :param retry: backoff for transient connection errors.
    """

    def __init__(
        self,
        host: str,
        *,
        port: int = 22,
        username: str | None = None,
        password: str | None = None,
        key_file: StrPath | None = None,
        passphrase: str | None = None,
        pkey: paramiko.PKey | None = None,
        agent: bool | None = None,
        known_hosts: KnownHostsArg = None,
        insecure_disable_host_key_verification: bool = False,
        connect_timeout: float = 30.0,
        timeout: float | None = 60.0,
        keepalive: int = 30,
        compress: bool = False,
        retry: RetryPolicy | None = None,
    ) -> None:
        keys = [] if pkey is None else [pkey]
        if key_file is not None:
            keys.append(load_private_key(key_file, passphrase))
        if agent is None:
            agent = not keys and password is None
        policy: Callable[[], HostKeyPolicy]
        if insecure_disable_host_key_verification:
            if known_hosts is not None:
                raise ValueError(
                    "known_hosts and insecure_disable_host_key_verification exclude each other"
                )
            warn_insecure(host, port)
            policy = NoVerification
        else:

            def policy() -> HostKeyPolicy:
                return KnownHosts(known_hosts)

        params = ConnectParams(
            host=host,
            port=port,
            username=username or getpass.getuser(),
            policy=policy,
            password=password,
            keys=keys,
            agent=agent,
            connect_timeout=connect_timeout,
            timeout=timeout,
            keepalive=keepalive,
            compress=compress,
        )
        self._setup(params, retry or RetryPolicy(), reconnect=True)
        self._run(lambda sftp: None)

    @classmethod
    def _from_params(cls, params: ConnectParams) -> SFTPClient:
        """Connect the transport only, without retries or reconnects (for sftpx.compat)."""
        self = cls.__new__(cls)
        self._setup(params, RetryPolicy(attempts=1), reconnect=False)
        self._transport = open_transport(params)
        return self

    def _setup(self, params: ConnectParams, retry: RetryPolicy, *, reconnect: bool) -> None:
        self._params = params
        self._retry = retry
        self._reconnect = reconnect
        self._transport: paramiko.Transport | None = None
        self._sftp: WireClient | None = None
        self._closed = False
        self._connects = 0

    def __repr__(self) -> str:
        p = self._params
        state = "closed" if self._closed else "open"
        return f"<SFTPClient {p.username}@{p.host}:{p.port} {state}>"

    def __enter__(self) -> SFTPClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        """Close the connection. Calling it again does nothing."""
        self._closed = True
        self._drop()

    @property
    def paramiko_client(self) -> paramiko.SFTPClient:
        """The underlying paramiko client, for operations sftpx does not wrap.

        It is replaced after a reconnect, so do not keep a reference to it.
        """
        return self._ensure()

    # -- connection handling -------------------------------------------------------------

    def _drop(self) -> None:
        transport = self._transport
        self._sftp = self._transport = None
        if transport is not None:
            # This closes the channel too. Closing the channel first would send a message,
            # which raises on a dead connection.
            transport.close()

    def _ensure(self) -> WireClient:
        if self._closed:
            raise SftpxError("this client is closed")
        if (self._transport is not None and not self._transport.is_active()) or (
            self._sftp is not None and self._sftp.channel.closed
        ):
            self._drop()
        if self._transport is None:
            if not self._reconnect:
                raise ConnectionLostError(f"the connection to {self._params.host} was lost")
            self._transport = open_transport(self._params)
        if self._sftp is None:
            transport = self._transport
            try:
                sftp = WireClient.from_transport(transport)
            except (paramiko.SSHException, EOFError, OSError) as exc:
                active = transport.is_active()
                self._drop()
                reason = "refused the sftp subsystem" if active else "dropped the connection"
                raise ConnectError(
                    f"{self._params.host} {reason}: {exc}", transient=not active
                ) from exc
            if sftp is None:  # pragma: no cover - only typed as possible
                raise ConnectError("could not open an SFTP channel")
            sftp.channel.settimeout(self._params.timeout)
            self._sftp = sftp
            self._connects += 1
        return self._sftp

    def _is_lost(self, exc: Exception) -> bool:
        if status_code(exc) is not None:
            return False  # the server answered, so the connection works
        if isinstance(exc, (paramiko.SSHException, EOFError, TimeoutError)):
            return True
        if not isinstance(exc, OSError) or self._sftp is None:
            return False
        # Local file errors are OSErrors too, so look at the channel itself.
        channel = self._sftp.channel
        return bool(channel.closed or channel.eof_received)

    def _run(
        self,
        operation: Callable[[WireClient], T],
        path: str | None = None,
        *,
        repeat: bool = True,
        progress: Callable[[], int] = lambda: 0,
    ) -> T:
        """Run an operation, reconnecting after transient connection errors.

        With ``repeat=False`` only connecting is retried, never the operation itself.
        """
        failures, seen = 0, progress()
        while True:
            error: Exception
            try:
                sftp = self._ensure()
            except ConnectError as exc:
                if not exc.transient:
                    raise
                error = exc
            else:
                try:
                    return operation(sftp)
                except SFTPError:
                    self._drop()  # the server broke the protocol, so replies are out of step
                    raise
                except Exception as exc:
                    if not self._is_lost(exc):
                        if isinstance(exc, OSError) and status_code(exc) is not None:
                            raise _with_path(exc, path) from exc
                        raise
                    self._drop()
                    if not repeat:
                        raise ConnectionLostError(
                            f"the connection to {self._params.host} was lost; "
                            "the operation may or may not have been applied"
                        ) from exc
                    error = exc
                except BaseException:
                    # Interrupted (Ctrl-C): part of a reply may be unread, so the stream
                    # cannot be used any more.
                    self._drop()
                    raise
            now = progress()
            failures = 1 if now > seen else failures + 1
            seen = max(seen, now)
            if failures >= self._retry.attempts:
                if isinstance(error, ConnectError):
                    raise error
                raise ConnectionLostError(
                    f"the connection to {self._params.host} was lost "
                    f"({failures} attempts without progress): {error}"
                ) from error
            pause = self._retry.delay(failures)
            log.warning(
                "connection to %s:%s lost (%s); retrying in %.1f s",
                self._params.host,
                self._params.port,
                type(error).__name__,
                pause,
            )
            time.sleep(pause)

    # -- metadata ------------------------------------------------------------------------

    def stat(self, path: str) -> FileStat:
        """Return attributes, following symlinks."""
        return self._run(lambda s: _file_stat(s.stat(path)), path)

    def lstat(self, path: str) -> FileStat:
        """Return attributes of the path itself, not of a symlink's target."""
        return self._run(lambda s: _file_stat(s.lstat(path)), path)

    def exists(self, path: str) -> bool:
        """Tell whether the path exists (False for a dangling symlink).

        Errors other than "no such file", such as missing permission, are raised.
        """
        try:
            self.stat(path)
        except FileNotFoundError:
            return False
        return True

    def scandir(self, path: str = ".") -> list[DirEntry]:
        """Return directory entries with attributes, sorted by name.

        Raises ``UnsafePathError`` if the server returns something that is not a plain name.
        """
        return self._run(lambda s: _entries(s, path), path)

    def listdir(self, path: str = ".") -> list[str]:
        """Return the names in a directory, sorted."""
        return [entry.name for entry in self.scandir(path)]

    def walk(self, top: str = ".") -> Iterator[tuple[str, list[str], list[str]]]:
        """Yield ``(directory, subdirectories, other names)`` top-down, like ``os.walk``.

        Symlinks are listed among the other names and never followed. Subdirectories
        removed from the yielded list are not visited.
        """
        pending = [(top, 0)]
        while pending:
            directory, depth = pending.pop()
            _check_depth(directory, depth)
            entries = self.scandir(directory)
            dirs = [e.name for e in entries if e.stat.is_dir]
            yield directory, dirs, [e.name for e in entries if not e.stat.is_dir]
            pending.extend((posixpath.join(directory, d), depth + 1) for d in reversed(dirs))

    def realpath(self, path: str = ".") -> str:
        """Return the server's absolute form of a path."""
        return self._run(lambda s: s.normalize(path), path)

    # -- changes (never repeated automatically) ------------------------------------------

    def mkdir(self, path: str, mode: int = 0o777) -> None:
        """Create a directory. ``mode`` is an ordinary integer such as ``0o755``."""
        self._run(lambda s: s.mkdir(path, mode), path, repeat=False)

    def makedirs(self, path: str, mode: int = 0o777, *, exist_ok: bool = True) -> None:
        """Create a directory and any missing parents."""
        created = False
        for directory in _ancestors(path):
            created = self._make_missing(directory, mode)
        if not created and not exist_ok:
            raise FileExistsError(f"{path!r} already exists")

    def _make_missing(self, path: str, mode: int) -> bool:
        try:
            info = self.stat(path)
        except FileNotFoundError:
            self.mkdir(path, mode)
            return True
        if not info.is_dir:
            raise NotADirectoryError(f"{path!r} exists and is not a directory")
        return False

    def rename(self, source: str, target: str, *, overwrite: bool = False) -> None:
        """Rename a path. With ``overwrite`` an existing target file is replaced.

        Without it the plain SFTP rename is used; OpenSSH refuses if the target exists,
        but some other servers replace it.
        """
        if overwrite:
            state = _Upload(target=target, part=source)
            try:
                self._run(lambda s: _replace(s, source, target, state), source, repeat=False)
            except Exception as exc:
                if state.backup:
                    raise _name_backup(exc, state) from exc
                raise
        else:
            self._run(lambda s: s.rename(source, target), source, repeat=False)

    def remove(self, path: str) -> None:
        """Delete a file or symlink."""
        self._run(lambda s: s.remove(path), path, repeat=False)

    def rmdir(self, path: str) -> None:
        """Delete an empty directory."""
        self._run(lambda s: s.rmdir(path), path, repeat=False)

    def chmod(self, path: str, mode: int) -> None:
        """Set permission bits, given as an ordinary integer such as ``0o640``."""
        self._run(lambda s: s.chmod(path, mode), path, repeat=False)

    # -- uploads -------------------------------------------------------------------------

    def put(
        self,
        localpath: StrPath,
        remotepath: str,
        *,
        callback: ProgressCallback | None = None,
        atomic: bool = True,
        confirm: bool = True,
        verify: bool = False,
        resume: ResumeMode = False,
        preserve_mtime: bool = False,
    ) -> TransferResult:
        """Upload a file.

        The data goes to a temporary name next to the target, is flushed to disk if the
        server supports that, and is then renamed over the target.

        :param callback: called as ``callback(bytes_done, bytes_total)``.
        :param atomic: False writes straight to the target, for servers or accounts that do
            not allow renames. Such an upload is not retried after a lost connection.
        :param confirm: compare the remote size before renaming.
        :param verify: read the whole file back and compare SHA-256 before renaming. This
            downloads as many bytes as were uploaded.
        :param resume: keep a partial upload when this call fails, and continue one left by
            an earlier call. True or ``"full"`` compares all of the existing part by reading
            it back; ``"sample"`` compares 16 blocks only.
        :param preserve_mtime: copy the local modification time.
        """
        if resume and not atomic:
            raise ValueError("resume needs atomic=True")
        with open(localpath, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat_module.S_ISREG(info.st_mode):
                raise ValueError(f"{os.fspath(localpath)!r} is not a regular file")
            return self._upload(
                source,
                remotepath,
                size=info.st_size,
                times=(info.st_atime, info.st_mtime),
                version=info.st_mtime_ns,
                callback=callback,
                atomic=atomic,
                confirm=confirm,
                verify=verify,
                resume=resume,
                set_times=preserve_mtime,
            )

    def putfo(
        self,
        source: IO[bytes],
        remotepath: str,
        *,
        size: int | None = None,
        callback: ProgressCallback | None = None,
        atomic: bool = True,
        confirm: bool = True,
        verify: bool = False,
    ) -> TransferResult:
        """Upload from a binary file object, starting at its current position.

        ``size`` limits how much is read and is passed to the callback; without it the object
        is read to the end. A lost connection is retried only if the object is seekable.
        """
        return self._upload(
            source,
            remotepath,
            size=size,
            times=None,
            version=0,
            callback=callback,
            atomic=atomic,
            confirm=confirm,
            verify=verify,
            resume=False,
            set_times=False,
        )

    def _upload(
        self,
        source: IO[bytes],
        remotepath: str,
        *,
        size: int | None,
        times: tuple[float, float] | None,
        version: int,
        callback: ProgressCallback | None,
        atomic: bool,
        confirm: bool,
        verify: bool,
        resume: ResumeMode,
        set_times: bool,
    ) -> TransferResult:
        name = split_remote_target(remotepath)
        seekable = source.seekable()
        base = source.tell() if seekable else 0
        state = _Upload()
        if resume:
            assert size is not None  # noqa: S101 - set by put()
            state.part = resumable_temp(name, size, version)
        connects = self._connects

        def once(sftp: WireClient) -> TransferResult:
            if not state.target:
                state.target = _resolve_link(sftp, remotepath) if atomic else remotepath
                part_name = state.part or random_temp(posixpath.basename(state.target))
                state.part = remote_sibling(state.target, part_name) if atomic else remotepath
            existing = _lstat(sftp, state.part) if resume or state.opened else None
            if state.renaming and existing is None:
                # The connection dropped during the rename; see whether it had happened.
                done = _lstat(sftp, state.target)
                if done is not None and done.st_size == state.acked:
                    return self._uploaded(sftp, state, "posix-rename", connects)
            state.renaming = False
            offset = 0
            if existing is not None:
                if not stat_module.S_ISREG(existing.st_mode or 0):
                    raise UnsafePathError(f"{state.part!r} exists and is not a regular file")
                found = existing.st_size or 0
                if state.opened:
                    # This call wrote it, and the server acknowledged this many bytes.
                    offset = state.acked if found >= state.acked else 0
                elif size is not None:
                    offset = _common_prefix(sftp, state.part, source, min(found, size), resume)
                    state.resumed_from = offset
                if offset == 0:
                    sftp.remove(state.part)
            digest = hashlib.sha256() if verify else None
            if seekable:
                source.seek(base)
                if digest is None:
                    source.seek(base + offset)
                else:
                    _feed(digest, source, offset)
            state.opened = True
            state.acked = offset
            mode = "r+b" if offset else ("wxb" if atomic else "wb")
            with sftp.opened(state.part, mode) as out:
                if offset and existing is not None and existing.st_size != offset:
                    out.truncate(offset)
                sent = _send(out, source, offset, size, state, callback, digest)
                if atomic:
                    self._finish_part(sftp, out, state, times if set_times else None)
            if size is not None and sent != size:
                raise TransferError(f"the source ended after {sent} of {size} bytes")
            if confirm:
                check_size(f"upload of {remotepath!r}", sent, sftp.stat(state.part).st_size)
            if digest is not None:
                state.sha256 = digest.hexdigest()
                if _remote_sha256(sftp, state.part, sent) != state.sha256:
                    raise ChecksumMismatchError(
                        f"read-back of {remotepath!r} differs from the data that was sent"
                    )
            if not atomic:
                if set_times and times is not None:
                    sftp.utime(state.part, times)
                return self._uploaded(sftp, state, "direct", connects)
            state.renaming = True
            method = _replace(sftp, state.part, state.target, state)
            return self._uploaded(sftp, state, method, connects)

        try:
            return self._run(
                once, remotepath, repeat=atomic and seekable, progress=lambda: state.acked
            )
        except BaseException as exc:
            if state.backup and isinstance(exc, Exception):
                raise _name_backup(exc, state) from exc
            if isinstance(exc, (ConnectError, ConnectionLostError)):
                raise  # nothing can be cleaned up without a connection
            # A part that failed a check must not be continued later.
            keep = state.backup or (resume and not isinstance(exc, TransferError))
            if atomic and state.opened and not keep:
                self._discard(state.part)
            raise

    @staticmethod
    def _finish_part(
        sftp: WireClient,
        out: paramiko.SFTPFile,
        state: _Upload,
        times: tuple[float, float] | None,
    ) -> None:
        previous = _lstat(sftp, state.target)
        if previous is not None and stat_module.S_ISREG(previous.st_mode or 0):
            try:
                out.chmod(stat_module.S_IMODE(previous.st_mode or 0))
            except OSError as exc:
                if status_code(exc) is None:
                    raise
                log.info("could not copy the mode of %r: %s", state.target, exc)
        if times is not None:
            out.utime(times)
        if not sftp.fsync(out):
            log.debug("the server does not support fsync")

    def _uploaded(
        self, sftp: WireClient, state: _Upload, method: str, connects: int
    ) -> TransferResult:
        if state.backup:
            _try_remove(sftp, state.backup)
        return TransferResult(
            size=state.acked,
            resumed_from=state.resumed_from,
            reconnects=self._connects - connects,
            method=method,
            sha256=state.sha256,
        )

    def _discard(self, part: str) -> None:
        if self._sftp is not None:
            try:
                self._sftp.remove(part)
            except (OSError, EOFError, paramiko.SSHException) as exc:
                log.warning("could not remove the temporary file %r: %s", part, exc)

    # -- downloads -----------------------------------------------------------------------

    def get(
        self,
        remotepath: str,
        localpath: StrPath | None = None,
        *,
        callback: ProgressCallback | None = None,
        verify: bool = False,
        resume: ResumeMode = False,
        preserve_mtime: bool = False,
    ) -> TransferResult:
        """Download a file. The local target is replaced only once the data is complete.

        :param localpath: the target file; by default the remote name in the current directory.
        :param verify: download the file a second time and compare SHA-256.
        :param resume: keep a partial download when this call fails, and continue one left by
            an earlier call. True or ``"full"`` compares the whole existing part with the
            server, which transfers as much as starting again; ``"sample"`` compares 16
            blocks and so saves traffic.
        :param preserve_mtime: copy the remote modification time.
        """
        return self._download_to(
            remotepath,
            local_target(localpath, remotepath),
            callback=callback,
            verify=verify,
            resume=resume,
            preserve_mtime=preserve_mtime,
        )

    def _download_to(
        self,
        remotepath: str,
        target: str,
        *,
        callback: ProgressCallback | None = None,
        verify: bool = False,
        resume: ResumeMode = False,
        preserve_mtime: bool = False,
    ) -> TransferResult:
        folder, name = os.path.split(target)
        state = _Download()
        connects = self._connects

        def discard() -> None:
            if state.handle is not None:
                state.handle.close()
                state.handle = None
                os.unlink(state.part)

        def open_part(size: int | None, mtime: float | None) -> IO[bytes]:
            keep = bool(resume) and size is not None and mtime is not None
            part = resumable_temp(name, size or 0, int(mtime or 0)) if keep else random_temp(name)
            state.part = os.path.join(folder, part)
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            flags |= getattr(os, "O_BINARY", 0) | (0 if keep else os.O_EXCL)
            handle = os.fdopen(os.open(state.part, flags, 0o666), "r+b")
            if not stat_module.S_ISREG(os.fstat(handle.fileno()).st_mode):
                handle.close()
                raise UnsafePathError(f"{state.part!r} is not a regular file")
            return handle

        def once(sftp: WireClient) -> TransferResult:
            with sftp.opened(remotepath, "rb") as remote:
                info = remote.stat()
                size = info.st_size
                identity = (size, info.st_mtime)
                if state.identity != identity:
                    if state.handle is not None:
                        log.info("%r changed on the server; starting again", remotepath)
                    discard()
                    state.handle = open_part(*identity)
                    state.identity, state.written = identity, 0
                    found = os.fstat(state.handle.fileno()).st_size
                    if found and size is not None:
                        state.written = _common_prefix(
                            sftp, remotepath, state.handle, min(found, size), resume
                        )
                    state.resumed_from = state.written
                handle = state.handle
                assert handle is not None  # noqa: S101 - opened above
                handle.seek(state.written)
                handle.truncate()
                for data in _blocks(sftp, remote, state.written, size):
                    handle.write(data)
                    state.written += len(data)
                    if callback is not None:
                        callback(state.written, size or 0)
            if size is not None:
                check_size(f"download of {remotepath!r}", size, state.written)
            handle.flush()
            sha256 = None
            if verify:
                handle.seek(0)
                digest = hashlib.sha256()
                _feed(digest, handle, state.written)
                sha256 = digest.hexdigest()
                if _remote_sha256(sftp, remotepath, state.written) != sha256:
                    raise ChecksumMismatchError(f"a second read of {remotepath!r} differs")
            mode = existing_mode(target)
            if mode is not None:
                os.chmod(state.part, mode)
            if preserve_mtime and info.st_mtime is not None:
                os.utime(state.part, (info.st_atime or info.st_mtime, info.st_mtime))
            os.fsync(handle.fileno())
            handle.close()
            state.handle = None
            os.replace(state.part, target)
            fsync_dir(folder)
            return TransferResult(
                size=state.written,
                resumed_from=state.resumed_from,
                reconnects=self._connects - connects,
                method="local-replace",
                sha256=sha256,
            )

        try:
            return self._run(once, remotepath, progress=lambda: state.written)
        except BaseException as exc:
            if resume and state.handle is not None and not isinstance(exc, TransferError):
                state.handle.close()
            elif state.part and os.path.lexists(state.part):
                if state.handle is not None:
                    state.handle.close()
                os.unlink(state.part)
            raise

    def getfo(
        self, remotepath: str, target: IO[bytes], *, callback: ProgressCallback | None = None
    ) -> int:
        """Write a remote file to a binary file object and return the number of bytes.

        After a lost connection the transfer continues where it stopped, unless the remote
        file changed in the meantime.
        """
        state = _Download()

        def once(sftp: WireClient) -> int:
            with sftp.opened(remotepath, "rb") as remote:
                info = remote.stat()
                size, identity = info.st_size, (info.st_size, info.st_mtime)
                if state.written and state.identity != identity:
                    raise TransferError(f"{remotepath!r} changed while it was downloaded")
                state.identity = identity
                for data in _blocks(sftp, remote, state.written, size):
                    target.write(data)
                    state.written += len(data)
                    if callback is not None:
                        callback(state.written, size or 0)
            if size is not None:
                check_size(f"download of {remotepath!r}", size, state.written)
            return state.written

        return self._run(once, remotepath, progress=lambda: state.written)

    # -- directory trees -----------------------------------------------------------------

    def get_recursive(
        self,
        remotedir: str,
        localdir: StrPath,
        *,
        follow_symlinks: bool = False,
        verify: bool = False,
        preserve_mtime: bool = False,
    ) -> TreeResult:
        """Download the contents of a directory into ``localdir`` (created if missing).

        Nothing is written outside ``localdir``: a name that is not a plain file name aborts
        the transfer, and local symlinks inside ``localdir`` are never written through.
        Remote symlinks are skipped and reported, or with ``follow_symlinks`` downloaded as
        ordinary files and directories.
        """
        os.makedirs(localdir, exist_ok=True)
        result = TreeResult()
        pending: list[tuple[str, str, tuple[str, ...]]] = [
            (remotedir, os.path.realpath(localdir), ())
        ]
        while pending:
            remote, local, parents = pending.pop()
            _check_depth(remote, len(parents))
            if follow_symlinks:
                real = self.realpath(remote)
                if real in parents:
                    result.skipped.append((remote, "symlink loop"))
                    continue
                parents = (*parents, real)
            else:
                parents = (*parents, remote)
            for entry in self.scandir(remote):
                path, info = posixpath.join(remote, entry.name), entry.stat
                if info.is_symlink:
                    if not follow_symlinks:
                        result.skipped.append((path, "symlink"))
                        continue
                    try:
                        info = self.stat(path)
                    except FileNotFoundError:
                        result.skipped.append((path, "dangling symlink"))
                        continue
                if info.is_dir:
                    pending.append((path, safe_subdir(local, entry.name), parents))
                elif info.is_file:
                    target = os.path.join(local, entry.name)
                    self._download_to(path, target, verify=verify, preserve_mtime=preserve_mtime)
                    result.files.append(path)
                else:
                    result.skipped.append((path, "not a regular file"))
        return result

    def put_recursive(
        self,
        localdir: StrPath,
        remotedir: str,
        *,
        follow_symlinks: bool = False,
        verify: bool = False,
        preserve_mtime: bool = False,
    ) -> TreeResult:
        """Upload the contents of a local directory into ``remotedir`` (created if missing).

        Local symlinks are skipped and reported unless ``follow_symlinks`` is set.
        """
        return self._put_tree(
            os.fspath(localdir),
            remotedir,
            follow_symlinks,
            lambda local, remote: self.put(
                local, remote, verify=verify, preserve_mtime=preserve_mtime
            ),
        )

    def _put_tree(
        self,
        localdir: str,
        remotedir: str,
        follow_symlinks: bool,
        put: Callable[[str, str], object],
        recurse: bool = True,
    ) -> TreeResult:
        result = TreeResult()
        pending: list[tuple[str, str, tuple[str, ...]]] = [(localdir, remotedir, ())]
        while pending:
            local, remote, parents = pending.pop()
            real = os.path.realpath(local)
            if real in parents:
                result.skipped.append((local, "symlink loop"))
                continue
            with os.scandir(local) as iterator:
                entries = sorted(iterator, key=lambda e: e.name)
            self.makedirs(remote)
            for entry in entries:
                target = posixpath.join(remote, entry.name)
                if entry.is_symlink() and not follow_symlinks:
                    result.skipped.append((entry.path, "symlink"))
                elif entry.is_dir():
                    if recurse:
                        pending.append((entry.path, target, (*parents, real)))
                elif entry.is_file():
                    put(entry.path, target)
                    result.files.append(entry.path)
                else:
                    dangling = entry.is_symlink() and not os.path.exists(entry.path)
                    reason = "dangling symlink" if dangling else "not a regular file"
                    result.skipped.append((entry.path, reason))
        return result


def connect(
    host: str,
    *,
    port: int = 22,
    username: str | None = None,
    password: str | None = None,
    key_file: StrPath | None = None,
    passphrase: str | None = None,
    pkey: paramiko.PKey | None = None,
    agent: bool | None = None,
    known_hosts: KnownHostsArg = None,
    insecure_disable_host_key_verification: bool = False,
    connect_timeout: float = 30.0,
    timeout: float | None = 60.0,
    keepalive: int = 30,
    compress: bool = False,
    retry: RetryPolicy | None = None,
) -> SFTPClient:
    """Connect and return an :class:`SFTPClient`, which documents the arguments."""
    return SFTPClient(
        host,
        port=port,
        username=username,
        password=password,
        key_file=key_file,
        passphrase=passphrase,
        pkey=pkey,
        agent=agent,
        known_hosts=known_hosts,
        insecure_disable_host_key_verification=insecure_disable_host_key_verification,
        connect_timeout=connect_timeout,
        timeout=timeout,
        keepalive=keepalive,
        compress=compress,
        retry=retry,
    )


def warn_insecure(host: str, port: int) -> None:
    """Emit the warning that goes with switched-off host-key verification."""
    warnings.warn(
        f"host-key verification is DISABLED for {host}:{port}; anyone on the network path can "
        "impersonate the server and capture credentials and data",
        InsecureHostKeyWarning,
        stacklevel=3,
    )


# -- helpers that work on an open session ------------------------------------------------


def _with_path(exc: OSError, path: str | None) -> OSError:
    """Rebuild a server-reported error so that it names the path."""
    if path is None or exc.filename is not None:
        return exc
    if exc.errno is not None:
        new = OSError(exc.errno, exc.strerror, path)
    else:
        new = OSError(f"{exc}: {path!r}")
    new.sftp_code = status_code(exc)  # type: ignore[attr-defined]
    return new


def _file_stat(attrs: paramiko.SFTPAttributes) -> FileStat:
    return FileStat(
        size=attrs.st_size,
        mode=attrs.st_mode,
        mtime=attrs.st_mtime,
        atime=attrs.st_atime,
        uid=attrs.st_uid,
        gid=attrs.st_gid,
    )


def _entries(sftp: WireClient, path: str) -> list[DirEntry]:
    entries = [
        DirEntry(check_name(attrs.filename), _file_stat(attrs)) for attrs in sftp.listdir_attr(path)
    ]
    return sorted(entries, key=lambda e: e.name)


def _check_depth(path: str, depth: int) -> None:
    if depth > MAX_DEPTH:
        raise TransferError(f"{path!r} is nested more than {MAX_DEPTH} levels deep")


def _ancestors(path: str) -> list[str]:
    """Return every directory leading to ``path``, outermost first, then ``path``."""
    result: list[str] = []
    current = path.rstrip("/") or "/"
    while current not in ("", "/", "."):
        result.append(current)
        current = posixpath.dirname(current)
    return result[::-1]


def _lstat(sftp: WireClient, path: str) -> paramiko.SFTPAttributes | None:
    try:
        return sftp.lstat(path)
    except FileNotFoundError:
        return None


def _resolve_link(sftp: WireClient, path: str) -> str:
    """If ``path`` is a working symlink, return what it points to, else ``path``."""
    info = _lstat(sftp, path)
    if info is None or not stat_module.S_ISLNK(info.st_mode or 0):
        return path
    try:
        sftp.stat(path)
    except FileNotFoundError:
        return path
    return sftp.normalize(path)


def _try_remove(sftp: WireClient, path: str) -> None:
    try:
        sftp.remove(path)
    except OSError as exc:
        if status_code(exc) is None:
            raise
        log.warning("could not remove %r: %s", path, exc)


def _replace(sftp: WireClient, source: str, target: str, state: _Upload) -> str:
    """Move ``source`` over ``target`` and return the method used."""
    try:
        sftp.posix_rename(source, target)
        return "posix-rename"
    except OSError as exc:
        if not sftp.lacks(b"posix-rename@openssh.com", exc):
            raise
    try:
        sftp.rename(source, target)
        return "rename"
    except OSError as exc:
        if status_code(exc) is None:
            raise
        previous = _lstat(sftp, target)
        if previous is None or stat_module.S_ISDIR(previous.st_mode or 0):
            raise
    # Plain rename refuses to overwrite. Move the old file aside instead of deleting it, so
    # that one complete version exists at every moment.
    backup = remote_sibling(target, random_temp(posixpath.basename(target)))
    state.backup = backup
    try:
        sftp.rename(target, backup)
    except OSError as exc:
        if status_code(exc) is not None:
            state.backup = ""
        raise
    try:
        sftp.rename(source, target)
    except OSError as exc:
        if status_code(exc) is not None:
            try:
                sftp.rename(backup, target)
                state.backup = ""
            except OSError as failure:
                if status_code(failure) is None:
                    raise
                log.error("could not move %r back to %r: %s", backup, target, failure)
        raise
    _try_remove(sftp, backup)
    state.backup = ""
    return "backup-rename"


def _name_backup(exc: Exception, state: _Upload) -> OSError:
    """Say where both versions are after a replacement stopped halfway."""
    lost = isinstance(exc, ConnectionError)
    message = (
        f"{exc}; replacing {state.target!r} stopped halfway: the old file "
        f"{'may be' if lost else 'is'} at {state.backup!r} and the new one at {state.part!r}"
    )
    return ConnectionLostError(message) if lost else TransferError(message)


def _feed(digest: Any, source: IO[bytes], length: int) -> None:
    """Hash the next ``length`` bytes of a local file."""
    while length > 0:
        data = source.read(min(1024 * 1024, length))
        if not data:
            raise TransferError("the local file became shorter during the transfer")
        digest.update(data)
        length -= len(data)


def _remote_sha256(sftp: WireClient, path: str, size: int) -> str:
    digest = hashlib.sha256()
    with sftp.opened(path, "rb") as remote:
        for data in read_range(sftp, remote, 0, size):
            digest.update(data)
    return digest.hexdigest()


def _common_prefix(
    sftp: WireClient, remotepath: str, local: IO[bytes], length: int, mode: ResumeMode
) -> int:
    """Return how many leading bytes of the two files can be kept."""
    if length <= 0:
        return 0
    with sftp.opened(remotepath, "rb") as remote:
        if mode == "sample":
            last = max(length - CHUNK, 0)
            for offset in sorted({last * i // (_SAMPLES - 1) for i in range(_SAMPLES)}):
                remote.seek(offset)
                local.seek(offset)
                count = min(CHUNK, length - offset)
                if remote.read(count) != local.read(count):
                    return 0
            return length
        matched = 0
        local.seek(0)
        for data in read_range(sftp, remote, 0, length):
            if local.read(len(data)) != data:
                break
            matched += len(data)
        return matched


def _blocks(
    sftp: WireClient, remote: paramiko.SFTPFile, start: int, size: int | None
) -> Iterator[bytes]:
    if size is not None:
        yield from read_range(sftp, remote, start, size)
        return
    remote.seek(start)
    while data := remote.read(CHUNK):
        yield data


def _send(
    out: paramiko.SFTPFile,
    source: IO[bytes],
    offset: int,
    size: int | None,
    state: _Upload,
    callback: ProgressCallback | None,
    digest: Any,
) -> int:
    """Write the source from ``offset`` on; return the resulting file size."""
    taken = offset

    def read() -> bytes:
        nonlocal taken
        data = source.read(CHUNK if size is None else min(CHUNK, size - taken))
        if not isinstance(data, bytes):
            raise TypeError(f"expected a binary file object, but read() gave {type(data).__name__}")
        taken += len(data)
        return data

    position, unacked = offset, 0
    out.seek(offset)
    chunk = read()
    while chunk:
        following = read()
        unacked += len(chunk)
        # paramiko ignores errors of pipelined writes nobody waits for. A write that is not
        # pipelined waits for all earlier ones too, so end every stretch with one.
        wait = not following or unacked >= _CHECKPOINT
        out.set_pipelined(not wait)
        out.write(chunk)
        position += len(chunk)
        if wait:
            state.acked, unacked = position, 0
        if digest is not None:
            digest.update(chunk)
        if callback is not None:
            callback(position, size or 0)
        chunk = following
    return position
