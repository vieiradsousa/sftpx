"""Asynchronous SFTP client on asyncssh (install ``sftpx[async]``).

It has the core operations of :class:`sftpx.SFTPClient` under the same names, the same
host-key policy and the same atomic uploads. It does not retry, resume or verify by
read-back.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import getpass
import logging
import os
import posixpath
import stat as stat_module
from collections.abc import AsyncIterator, Callable, Iterator
from types import TracebackType
from typing import IO, Any

try:
    import asyncssh
except ImportError as exc:  # pragma: no cover
    raise ImportError("sftpx.aio needs asyncssh: pip install 'sftpx[async]'") from exc

from ._common import (
    MAX_DEPTH,
    DirEntry,
    FileStat,
    ProgressCallback,
    TransferResult,
    TreeResult,
    check_name,
    check_size,
    existing_mode,
    fsync_dir,
    local_target,
    random_temp,
    remote_sibling,
    safe_subdir,
    split_remote_target,
)
from ._connect import TOO_MANY_KEYS, agent_timeout
from .client import StrPath, _ancestors, warn_insecure
from .errors import (
    AuthError,
    ConnectError,
    ConnectionLostError,
    HostKeyError,
    SftpxError,
    TransferError,
)
from .hostkeys import HostKeyPolicy, KnownHosts, KnownHostsArg, NoVerification, order_algorithms

log = logging.getLogger("sftpx")

_WINDOW = 4 * 1024 * 1024
# Plain keys only: host certificates are not supported, and SHA-1 signatures are left out.
_HOST_KEY_ALGORITHMS = (
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
    "rsa-sha2-256",
)
# Errors with which a server answers a request it will not carry out.
_REFUSED = (asyncssh.SFTPFailure, asyncssh.SFTPPermissionDenied, asyncssh.SFTPOpUnsupported)


class _HalfReplaced(TransferError):
    """The old file was moved aside and neither file could be moved to the target."""


class _Verifier(asyncssh.SSHClient):
    def __init__(self, policy: HostKeyPolicy, host: str, port: int) -> None:
        self._policy, self._host, self._port = policy, host, port
        self.error: HostKeyError | None = None

    def validate_host_public_key(
        self, host: str, addr: str, port: int, key: asyncssh.SSHKey
    ) -> bool:
        try:
            self._policy.verify(self._host, self._port, key.public_data)
        except HostKeyError as exc:
            self.error = exc
            return False
        return True


class AsyncSFTPClient:
    """An SFTP session for asyncio. Use it with ``async with``.

    The arguments mean the same as those of :class:`sftpx.SFTPClient`. Operations on one
    client may run concurrently.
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
        agent: bool | None = None,
        known_hosts: KnownHostsArg = None,
        insecure_disable_host_key_verification: bool = False,
        connect_timeout: float = 30.0,
        keepalive: int = 30,
    ) -> None:
        if insecure_disable_host_key_verification:
            if known_hosts is not None:
                raise ValueError(
                    "known_hosts and insecure_disable_host_key_verification exclude each other"
                )
            warn_insecure(host, port)
        self._host, self._port = host, port
        self._username = username or getpass.getuser()
        self._password = password
        self._key_file = None if key_file is None else os.path.expanduser(os.fspath(key_file))
        self._passphrase = passphrase
        self._agent = agent if agent is not None else key_file is None and password is None
        self._known_hosts = known_hosts
        self._insecure = insecure_disable_host_key_verification
        self._connect_timeout = connect_timeout
        self._keepalive = keepalive
        self._connection: asyncssh.SSHClientConnection | None = None
        self._session: asyncssh.SFTPClient | None = None

    def __repr__(self) -> str:
        state = "closed" if self._session is None else "open"
        return f"<AsyncSFTPClient {self._username}@{self._host}:{self._port} {state}>"

    async def __aenter__(self) -> AsyncSFTPClient:
        await self.open()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.close()

    async def open(self) -> None:
        """Connect, verify the host key and authenticate."""
        if self._session is not None:
            return
        where = f"{self._host}:{self._port}"
        policy: HostKeyPolicy = (
            NoVerification() if self._insecure else KnownHosts(self._known_hosts)
        )
        keys: list[asyncssh.SSHKey | asyncssh.SSHKeyPair] = []
        if self._key_file is not None:
            try:
                keys.append(asyncssh.read_private_key(self._key_file, self._passphrase))
            except (asyncssh.KeyImportError, asyncssh.KeyEncryptionError) as exc:
                raise AuthError(f"could not load private key {self._key_file}: {exc}") from exc
        verifier = _Verifier(policy, self._host, self._port)
        algorithms = order_algorithms(
            _HOST_KEY_ALGORITHMS, policy.known_types(self._host, self._port)
        )
        # asyncssh ignores its agent_path unless client_keys is given, and an empty list there
        # means the default key files. So get the agent's keys here and pass them on.
        agent = None
        if self._agent:
            agent, agent_keys = await _open_agent(self._connect_timeout)
            keys.extend(agent_keys)
        try:
            if not keys and self._password is None:
                raise AuthError(
                    "no credentials to try: pass password= or key_file=, or load a key into "
                    "ssh-agent"
                )
            self._connection = await asyncssh.connect(
                self._host,
                self._port,
                username=self._username,
                password=self._password,
                client_keys=keys or None,
                agent_path=None,
                # GSS key exchange authenticates the server through Kerberos and never looks
                # at its host key, so it would bypass known_hosts.
                gss_host=None,
                gss_kex=False,
                gss_auth=False,
                config=None,
                # Empty lists trust nothing by themselves, so every key goes to _Verifier.
                # None would switch checking off.
                known_hosts=([], [], []),
                server_host_key_algs=algorithms,
                client_factory=lambda: verifier,
                connect_timeout=self._connect_timeout,
                login_timeout=self._connect_timeout,
                keepalive_interval=self._keepalive,
            )
            self._session = await self._connection.start_sftp_client()
        except BaseException as exc:
            await self.close()
            if verifier.error is not None:
                raise verifier.error from None
            if isinstance(exc, asyncssh.PermissionDenied):
                raise AuthError(f"authentication as {self._username!r} on {where} failed") from exc
            if isinstance(exc, asyncssh.DisconnectError) and (
                "too many authentication failures" in exc.reason.lower()
            ):
                raise AuthError(
                    f"authentication as {self._username!r} on {where} failed ({TOO_MANY_KEYS})"
                ) from exc
            # On Python 3.10 asyncio.TimeoutError is not an OSError.
            if isinstance(exc, (OSError, asyncio.TimeoutError, asyncssh.Error)):
                reason = str(exc) or "timed out"
                raise ConnectError(f"could not connect to {where}: {reason}") from exc
            raise
        finally:
            if agent is not None:
                agent.close()

    async def close(self) -> None:
        """Close the connection. Calling it again does nothing."""
        session, connection = self._session, self._connection
        self._session = self._connection = None
        if session is not None:
            session.exit()
        if connection is not None:
            connection.close()
            await connection.wait_closed()

    @property
    def _sftp(self) -> asyncssh.SFTPClient:
        if self._session is None:
            raise SftpxError("this client is not open; use 'async with'")
        return self._session

    # -- metadata ------------------------------------------------------------------------

    async def stat(self, path: str) -> FileStat:
        """Return attributes, following symlinks."""
        with _translated(path):
            return _file_stat(await self._sftp.stat(path))

    async def lstat(self, path: str) -> FileStat:
        """Return attributes of the path itself, not of a symlink's target."""
        with _translated(path):
            return _file_stat(await self._sftp.lstat(path))

    async def exists(self, path: str) -> bool:
        """Tell whether the path exists (False for a dangling symlink)."""
        return await _or_none(self.stat, path) is not None

    async def scandir(self, path: str = ".") -> list[DirEntry]:
        """Return directory entries with attributes, sorted by name."""
        with _translated(path):
            names = await self._sftp.readdir(path)
        entries = [
            DirEntry(check_name(_text(n.filename)), _file_stat(n.attrs))
            for n in names
            if n.filename not in (".", "..")
        ]
        return sorted(entries, key=lambda e: e.name)

    async def listdir(self, path: str = ".") -> list[str]:
        """Return the names in a directory, sorted."""
        return [entry.name for entry in await self.scandir(path)]

    async def walk(self, top: str = ".") -> AsyncIterator[tuple[str, list[str], list[str]]]:
        """Yield ``(directory, subdirectories, other names)`` top-down, like ``os.walk``."""
        pending = [(top, 0)]
        while pending:
            directory, depth = pending.pop()
            _check_depth(directory, depth)
            entries = await self.scandir(directory)
            dirs = [e.name for e in entries if e.stat.is_dir]
            yield directory, dirs, [e.name for e in entries if not e.stat.is_dir]
            pending.extend((posixpath.join(directory, d), depth + 1) for d in reversed(dirs))

    # -- changes -------------------------------------------------------------------------

    async def mkdir(self, path: str, mode: int = 0o777) -> None:
        """Create a directory."""
        with _translated(path):
            await self._sftp.mkdir(path, asyncssh.SFTPAttrs(permissions=mode))

    async def makedirs(self, path: str, mode: int = 0o777, *, exist_ok: bool = True) -> None:
        """Create a directory and any missing parents."""
        created = False
        for directory in _ancestors(path):
            info = await _or_none(self.stat, directory)
            created = info is None
            if info is None:
                await self.mkdir(directory, mode)
            elif not info.is_dir:
                raise NotADirectoryError(f"{directory!r} exists and is not a directory")
        if not created and not exist_ok:
            raise FileExistsError(f"{path!r} already exists")

    async def rename(self, source: str, target: str, *, overwrite: bool = False) -> None:
        """Rename a path. With ``overwrite`` an existing target file is replaced."""
        if overwrite:
            await self._replace(source, target)
        else:
            with _translated(source):
                await self._sftp.rename(source, target)

    async def remove(self, path: str) -> None:
        """Delete a file or symlink."""
        with _translated(path):
            await self._sftp.remove(path)

    async def rmdir(self, path: str) -> None:
        """Delete an empty directory."""
        with _translated(path):
            await self._sftp.rmdir(path)

    # -- transfers -----------------------------------------------------------------------

    async def put(
        self,
        localpath: StrPath,
        remotepath: str,
        *,
        callback: ProgressCallback | None = None,
        preserve_mtime: bool = False,
    ) -> TransferResult:
        """Upload a file atomically: temporary name, size check, fsync, rename."""
        split_remote_target(remotepath)
        with open(localpath, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat_module.S_ISREG(info.st_mode):
                raise ValueError(f"{os.fspath(localpath)!r} is not a regular file")
            target = await self._resolve_link(remotepath)
            previous = await _or_none(self.lstat, target)
            part = remote_sibling(target, random_temp(posixpath.basename(target)))
            try:
                with _translated(remotepath):
                    size = await self._write_part(source, part, info.st_size, callback)
                    if previous is not None and previous.is_file:
                        mode = stat_module.S_IMODE(previous.mode or 0)
                        # Best effort, as in the sync client: some servers forbid chmod.
                        with contextlib.suppress(*_REFUSED):
                            await self._sftp.chmod(part, mode)
                    if preserve_mtime:
                        await self._sftp.utime(part, (int(info.st_atime), int(info.st_mtime)))
                    found = (await self._sftp.stat(part)).size
                check_size(f"upload of {remotepath!r}", size, found)
                method = await self._replace(part, target)
            except (ConnectionLostError, _HalfReplaced):
                raise  # not possible or, with the old file moved away, not wanted
            except BaseException:
                with contextlib.suppress(asyncssh.Error, OSError):
                    await self._sftp.remove(part)
                raise
        return TransferResult(size=size, method=method)

    async def _write_part(
        self, source: IO[bytes], part: str, size: int, callback: ProgressCallback | None
    ) -> int:
        done = 0
        async with self._sftp.open(part, "xb") as out:
            while done < size:
                data = await asyncio.to_thread(source.read, min(_WINDOW, size - done))
                if not data:
                    raise TransferError(f"the source ended after {done} of {size} bytes")
                await out.write(data, done)
                done += len(data)
                if callback is not None:
                    callback(done, size)
            with contextlib.suppress(asyncssh.SFTPOpUnsupported):
                await out.fsync()
        return done

    async def get(
        self,
        remotepath: str,
        localpath: StrPath | None = None,
        *,
        callback: ProgressCallback | None = None,
        preserve_mtime: bool = False,
    ) -> TransferResult:
        """Download a file. The local target is replaced only once the data is complete."""
        target = local_target(localpath, remotepath)
        return await self._download_to(remotepath, target, callback, preserve_mtime)

    async def _download_to(
        self,
        remotepath: str,
        target: str,
        callback: ProgressCallback | None,
        preserve_mtime: bool,
    ) -> TransferResult:
        folder, name = os.path.split(target)
        part = os.path.join(folder, random_temp(name))
        with _translated(remotepath):
            async with self._sftp.open(remotepath, "rb") as remote:
                info = await remote.stat()
                size, done = info.size, 0
                try:
                    with open(part, "xb") as out:
                        while size is None or done < size:
                            count = _WINDOW if size is None else min(_WINDOW, size - done)
                            data: Any = await remote.read(count, done)
                            if not data:
                                break
                            await asyncio.to_thread(out.write, data)
                            done += len(data)
                            if callback is not None:
                                callback(done, size or 0)
                        out.flush()
                        await asyncio.to_thread(os.fsync, out.fileno())
                    if size is not None:
                        check_size(f"download of {remotepath!r}", size, done)
                    mode = existing_mode(target)
                    if mode is not None:
                        os.chmod(part, mode)
                    if preserve_mtime and info.mtime is not None:
                        os.utime(part, (info.atime or info.mtime, info.mtime))
                    os.replace(part, target)
                except BaseException:
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(part)
                    raise
        fsync_dir(folder)
        return TransferResult(size=done, method="local-replace")

    async def get_recursive(
        self,
        remotedir: str,
        localdir: StrPath,
        *,
        follow_symlinks: bool = False,
        preserve_mtime: bool = False,
    ) -> TreeResult:
        """Download a directory's contents; see :meth:`sftpx.SFTPClient.get_recursive`."""
        os.makedirs(localdir, exist_ok=True)
        result = TreeResult()
        pending: list[tuple[str, str, tuple[str, ...]]] = [
            (remotedir, os.path.realpath(localdir), ())
        ]
        while pending:
            remote, local, parents = pending.pop()
            _check_depth(remote, len(parents))
            real = remote
            if follow_symlinks:
                with _translated(remote):
                    real = _text(await self._sftp.realpath(remote))
                if real in parents:
                    result.skipped.append((remote, "symlink loop"))
                    continue
            for entry in await self.scandir(remote):
                path = posixpath.join(remote, entry.name)
                info: FileStat | None = entry.stat
                if entry.stat.is_symlink:
                    if not follow_symlinks:
                        result.skipped.append((path, "symlink"))
                        continue
                    info = await _or_none(self.stat, path)
                    if info is None:
                        result.skipped.append((path, "dangling symlink"))
                        continue
                if info is not None and info.is_dir:
                    pending.append((path, safe_subdir(local, entry.name), (*parents, real)))
                elif info is not None and info.is_file:
                    target = os.path.join(local, entry.name)
                    await self._download_to(path, target, None, preserve_mtime)
                    result.files.append(path)
                else:
                    result.skipped.append((path, "not a regular file"))
        return result

    async def put_recursive(
        self,
        localdir: StrPath,
        remotedir: str,
        *,
        preserve_mtime: bool = False,
    ) -> TreeResult:
        """Upload a directory's contents. Local symlinks are skipped and reported."""
        result = TreeResult()
        pending = [(os.fspath(localdir), remotedir)]
        while pending:
            local, remote = pending.pop()
            with os.scandir(local) as iterator:
                entries = sorted(iterator, key=lambda e: e.name)
            await self.makedirs(remote)
            for entry in entries:
                target = posixpath.join(remote, entry.name)
                if entry.is_symlink():
                    result.skipped.append((entry.path, "symlink"))
                elif entry.is_dir():
                    pending.append((entry.path, target))
                elif entry.is_file():
                    await self.put(entry.path, target, preserve_mtime=preserve_mtime)
                    result.files.append(entry.path)
                else:
                    result.skipped.append((entry.path, "not a regular file"))
        return result

    # -- helpers -------------------------------------------------------------------------

    async def _resolve_link(self, path: str) -> str:
        info = await _or_none(self.lstat, path)
        if info is None or not info.is_symlink or not await self.exists(path):
            return path
        with _translated(path):
            return _text(await self._sftp.realpath(path))

    async def _replace(self, source: str, target: str) -> str:
        """Move ``source`` over ``target``; the same steps as in the sync client."""
        with _translated(target):
            try:
                await self._sftp.posix_rename(source, target)
                return "posix-rename"
            except asyncssh.SFTPOpUnsupported:
                pass
        previous = await _or_none(self.lstat, target)
        if previous is None:
            with _translated(target):
                await self._sftp.rename(source, target)
            return "rename"
        if previous.is_dir:
            raise IsADirectoryError(f"{target!r} is a directory")
        backup = remote_sibling(target, random_temp(posixpath.basename(target)))
        with _translated(target):
            await self._sftp.rename(target, backup)
            try:
                await self._sftp.rename(source, target)
            except BaseException as exc:
                try:
                    await self._sftp.rename(backup, target)
                except (asyncssh.Error, OSError) as failure:
                    message = (
                        f"{exc}; replacing {target!r} stopped halfway and undoing it failed "
                        f"({failure}): look for the old file at {backup!r} and the new one at "
                        f"{source!r}"
                    )
                    if isinstance(exc, Exception):
                        raise _HalfReplaced(message) from exc
                    log.error("%s", message)
                raise
            with contextlib.suppress(*_REFUSED):
                await self._sftp.remove(backup)
        return "backup-rename"


def connect(
    host: str,
    *,
    port: int = 22,
    username: str | None = None,
    password: str | None = None,
    key_file: StrPath | None = None,
    passphrase: str | None = None,
    agent: bool | None = None,
    known_hosts: KnownHostsArg = None,
    insecure_disable_host_key_verification: bool = False,
    connect_timeout: float = 30.0,
    keepalive: int = 30,
) -> AsyncSFTPClient:
    """Return an :class:`AsyncSFTPClient` to use with ``async with``."""
    return AsyncSFTPClient(
        host,
        port=port,
        username=username,
        password=password,
        key_file=key_file,
        passphrase=passphrase,
        agent=agent,
        known_hosts=known_hosts,
        insecure_disable_host_key_verification=insecure_disable_host_key_verification,
        connect_timeout=connect_timeout,
        keepalive=keepalive,
    )


async def _open_agent(
    timeout: float,
) -> tuple[asyncssh.SSHAgentClient | None, list[asyncssh.SSHKeyPair]]:
    """Return the running ssh-agent and its keys, or None if there is no usable one."""
    path = os.environ.get("SSH_AUTH_SOCK")
    if not path:
        return None, []
    agent: asyncssh.SSHAgentClient | None = None

    async def load() -> list[asyncssh.SSHKeyPair]:
        nonlocal agent
        agent = await asyncssh.connect_agent(path)
        return list(await agent.get_keys())

    try:
        keys = await asyncio.wait_for(load(), timeout)
        return agent, keys
    except BaseException as exc:
        if agent is not None:
            agent.close()
        if isinstance(exc, asyncio.TimeoutError):
            raise AuthError(agent_timeout(timeout)) from exc
        if isinstance(exc, (OSError, ValueError, asyncssh.Error)):
            log.info("ssh-agent is not usable: %s", exc)
            return None, []
        raise


async def _or_none(operation: Callable[[str], Any], path: str) -> FileStat | None:
    try:
        result: FileStat = await operation(path)
    except FileNotFoundError:
        return None
    return result


@contextlib.contextmanager
def _translated(path: str) -> Iterator[None]:
    """Turn asyncssh errors into the exceptions the sync client raises."""
    try:
        yield
    except SftpxError:
        raise
    except (asyncssh.SFTPNoSuchFile, asyncssh.SFTPNoSuchPath) as exc:
        raise FileNotFoundError(errno.ENOENT, exc.reason, path) from exc
    except asyncssh.SFTPPermissionDenied as exc:
        raise PermissionError(errno.EACCES, exc.reason, path) from exc
    except (
        asyncssh.SFTPConnectionLost,
        asyncssh.SFTPNoConnection,
        asyncssh.DisconnectError,
        asyncssh.ChannelOpenError,
        ConnectionError,
    ) as exc:
        raise ConnectionLostError(f"the connection was lost: {exc}") from exc
    except asyncssh.SFTPError as exc:
        raise OSError(f"{exc.reason}: {path!r}") from exc


def _text(value: str | bytes) -> str:
    return value if isinstance(value, str) else os.fsdecode(value)


def _file_stat(attrs: asyncssh.SFTPAttrs) -> FileStat:
    return FileStat(
        size=attrs.size,
        mode=attrs.permissions,
        mtime=attrs.mtime,
        atime=attrs.atime,
        uid=attrs.uid,
        gid=attrs.gid,
    )


def _check_depth(path: str, depth: int) -> None:
    if depth > MAX_DEPTH:
        raise TransferError(f"{path!r} is nested more than {MAX_DEPTH} levels deep")
