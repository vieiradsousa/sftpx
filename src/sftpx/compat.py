"""A pysftp-shaped interface on top of sftpx.

``import sftpx.compat as pysftp`` offers the classes, methods and parameters of pysftp
0.2.9. Every intentional difference is listed in the README under "Differences from
pysftp".
"""

from __future__ import annotations

import contextlib
import logging
import os
import posixpath
import stat as stat_module
import tempfile
import warnings
from collections.abc import Callable, Iterator, Sequence
from types import TracebackType
from typing import IO, Any

import paramiko
from paramiko import AuthenticationException, SSHException

from ._common import local_target
from ._connect import ConnectParams, load_private_key
from ._wire import status_code
from .client import SFTPClient, warn_insecure
from .errors import AuthError, ConnectError, HostKeyError, TransferError
from .hostkeys import (
    HostKeyPolicy,
    NoVerification,
    host_label,
    mismatch_error,
    revoked_error,
    unknown_error,
)

__all__ = [
    "AuthenticationException",
    "CnOpts",
    "Connection",
    "ConnectionException",
    "CredentialException",
    "HostKeyVerificationException",
    "HostKeysException",
    "SSHException",
    "WTCallbacks",
    "cd",
    "known_hosts",
    "path_advance",
    "path_retreat",
    "reparent",
    "st_mode_to_int",
    "walktree",
]

ProgressCallback = Callable[[int, int], object]
PathCallback = Callable[[str], object]


# -- exceptions --------------------------------------------------------------------------


class ConnectionException(SSHException):
    """The server could not be reached. ``args`` is ``(host, port)``."""

    def __init__(self, host: str, port: int, reason: str = "") -> None:
        super().__init__(host, port)
        self.message = f"Could not connect to {host}:{port}.  {reason}".rstrip()

    def __str__(self) -> str:
        return self.message


class CredentialException(Exception):
    """No user name or no credential was given."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class HostKeysException(Exception):
    """There is a problem with the configured host keys."""


class HostKeyVerificationException(HostKeysException, SSHException):
    """The server's host key is unknown, changed or revoked."""


# -- options -----------------------------------------------------------------------------


class _HostKeys(paramiko.HostKeys):
    """HostKeys that keeps ``@revoked`` lines apart and survives malformed lines."""

    def __init__(self) -> None:
        super().__init__()
        self.revoked: dict[bytes, str] = {}

    def load(self, filename: int | str | bytes | os.PathLike[str] | os.PathLike[bytes]) -> None:
        with open(filename, encoding="utf-8", errors="replace") as handle:
            for number, raw in enumerate(handle, 1):
                line = raw.strip()
                marker, _, rest = line.partition(" ") if line.startswith("@") else ("", "", line)
                if not rest or rest.startswith("#") or marker not in ("", "@revoked"):
                    continue
                try:
                    entry = paramiko.hostkeys.HostKeyEntry.from_line(rest.strip(), number)
                except (paramiko.hostkeys.InvalidHostKey, SSHException):
                    continue
                if entry is None or entry.key is None:
                    continue
                if marker:
                    self.revoked[entry.key.asbytes()] = f"{filename!s}:{number}"
                    continue
                for name in entry.hostnames or []:
                    # Like pysftp: of several keys of one type, the first one counts.
                    if entry.key.get_name() not in (self.lookup(name) or {}):
                        self.add(name, entry.key.get_name(), entry.key)


class CnOpts:
    """Connection options: ``log``, ``compression``, ``ciphers`` and ``hostkeys``.

    Set ``insecure_disable_host_key_verification = True`` to accept any server key.
    pysftp's ``hostkeys = None`` raises instead of switching verification off silently.
    """

    def __init__(self, knownhosts: str | None = None) -> None:
        self.log: bool | str = False
        self.compression = False
        self.ciphers: Sequence[str] | None = None
        self.insecure_disable_host_key_verification = False
        self.knownhosts = knownhosts if knownhosts is not None else known_hosts()
        self._hostkeys: paramiko.HostKeys = _HostKeys()
        try:
            self._hostkeys.load(self.knownhosts)
        except OSError:
            warnings.warn(
                f"Failed to load HostKeys from {self.knownhosts}.  You will need to explicitly "
                "load HostKeys (cnopts.hostkeys.load(filename)).",
                UserWarning,
                stacklevel=2,
            )
        else:
            if len(self._hostkeys.items()) == 0:
                raise HostKeysException("No Host Keys Found")

    @property
    def hostkeys(self) -> paramiko.HostKeys:
        """The paramiko ``HostKeys`` object used to check the server."""
        return self._hostkeys

    @hostkeys.setter
    def hostkeys(self, value: paramiko.HostKeys | None) -> None:
        if value is None:
            raise HostKeysException(
                "cnopts.hostkeys = None would switch host-key verification off, which lets "
                "anyone on the network path impersonate the server. Load the server's key with "
                "cnopts.hostkeys.load(filename) or cnopts.hostkeys.add(host, keytype, key). To "
                "accept any key anyway, set "
                "cnopts.insecure_disable_host_key_verification = True."
            )
        self._hostkeys = value

    def get_hostkey(self, host: str) -> paramiko.PKey:
        """Return the first known key of a host or raise ``SSHException``."""
        found = self._hostkeys.lookup(host)
        if found is None:
            raise SSHException(f"No hostkey for host {host} found.")
        return next(iter(found.values()))


class _CnOptsPolicy:
    """Checks a server key against ``CnOpts.hostkeys``."""

    def __init__(self, options: CnOpts) -> None:
        self._keys = options.hostkeys
        self._path = options.knownhosts

    def _known(self, host: str, port: int) -> dict[str, paramiko.PKey]:
        # pysftp looked up the bare host name whatever the port; accept that as well.
        found = self._keys.lookup(host_label(host, port)) or self._keys.lookup(host)
        return dict(found or {})

    def known_types(self, host: str, port: int) -> list[str]:
        return list(self._known(host, port))

    def verify(self, host: str, port: int, blob: bytes) -> None:
        revoked: dict[bytes, str] = getattr(self._keys, "revoked", {})
        if blob in revoked:
            raise revoked_error(host, port, blob, revoked[blob])
        known = [key.asbytes() for key in self._known(host, port).values()]
        if blob in known:
            return
        if known:
            source = "cnopts.hostkeys"
            raise mismatch_error(host, port, blob, [(k, source) for k in known], self._path)
        raise unknown_error(host, port, blob, [self._path])


# -- the connection ----------------------------------------------------------------------


class Connection:
    """Connects on construction, like ``pysftp.Connection``.

    Arguments, defaults and method names are those of pysftp 0.2.9.
    """

    def __init__(
        self,
        host: str,
        username: str | None = None,
        private_key: str | paramiko.PKey | None = None,
        password: str | None = None,
        port: int = 22,
        private_key_pass: str | None = None,
        ciphers: Sequence[str] | None = None,
        log: bool | str = False,
        cnopts: CnOpts | None = None,
        default_path: str | None = None,
    ) -> None:
        self._client: SFTPClient | None = None
        self._log_handler: logging.Handler | None = None
        self._cnopts = options = cnopts or CnOpts()
        self._default_path = default_path
        if log:
            warnings.warn(
                "log parameter is deprecated. Use cnopts param.", DeprecationWarning, stacklevel=2
            )
            options.log = log
        if ciphers is not None:
            warnings.warn(
                "ciphers parameter is deprecated. Use cnopts param.",
                DeprecationWarning,
                stacklevel=2,
            )
            options.ciphers = ciphers
        username = username or os.environ.get("LOGNAME")
        if username is None:
            raise CredentialException("No username specified.")
        keys = [] if password is not None else [_private_key(private_key, private_key_pass)]

        policy: Callable[[], HostKeyPolicy]
        if options.insecure_disable_host_key_verification:
            warn_insecure(host, port)
            policy = NoVerification
        else:

            def policy() -> HostKeyPolicy:
                return _CnOptsPolicy(options)

        def configure(transport: paramiko.Transport) -> None:
            if options.ciphers is not None:
                transport.get_security_options().ciphers = tuple(options.ciphers)

        self._start_log()
        params = ConnectParams(
            host=host,
            port=port,
            username=username,
            policy=policy,
            password=password,
            keys=keys,
            timeout=None,
            compress=options.compression,
            configure=configure,
        )
        try:
            self._client = SFTPClient._from_params(params)
        except BaseException as exc:
            self._stop_log()
            if isinstance(exc, HostKeyError):
                raise HostKeyVerificationException(str(exc)) from exc
            if isinstance(exc, AuthError):
                raise AuthenticationException(str(exc)) from exc
            if isinstance(exc, ConnectError):
                raise ConnectionException(host, port, str(exc)) from exc
            raise

    # -- plumbing ------------------------------------------------------------------------

    def _start_log(self) -> None:
        if not self._cnopts.log:
            return
        if isinstance(self._cnopts.log, bool):
            handle, self._cnopts.log = tempfile.mkstemp(".txt", "ssh-")
            os.close(handle)
        handler = logging.FileHandler(self._cnopts.log)
        handler.setFormatter(
            logging.Formatter("%(levelname)-.3s [%(asctime)s.%(msecs)03d] %(name)s: %(message)s")
        )
        logger = logging.getLogger("paramiko")
        logger.addHandler(handler)
        logger.setLevel(logging.DEBUG)
        self._log_handler = handler

    def _stop_log(self) -> None:
        if self._log_handler is not None:
            logging.getLogger("paramiko").removeHandler(self._log_handler)
            self._log_handler.close()
            self._log_handler = None

    @property
    def _live(self) -> SFTPClient:
        if self._client is None:
            raise SSHException("the connection is closed")
        return self._client

    @property
    def _sftp(self) -> paramiko.SFTPClient:
        client = self._live
        fresh = client._sftp is None
        try:
            sftp = client.paramiko_client
        except ConnectError as exc:
            raise SSHException(str(exc)) from exc
        if fresh and self._default_path is not None:
            sftp.chdir(self._default_path)
        return sftp

    @property
    def _transport(self) -> paramiko.Transport:
        transport = self._live._transport
        if transport is None:
            raise SSHException("the connection was lost")
        return transport

    def close(self) -> None:
        """Close the connection."""
        if self._client is not None:
            self._client.close()
            self._client = None
        self._stop_log()

    def __del__(self) -> None:
        if hasattr(self, "_log_handler"):
            self.close()

    def __enter__(self) -> Connection:
        return self

    def __exit__(
        self,
        etype: type[BaseException] | None,
        value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    # -- transfers -----------------------------------------------------------------------

    def get(
        self,
        remotepath: str,
        localpath: str | None = None,
        callback: ProgressCallback | None = None,
        preserve_mtime: bool = False,
    ) -> None:
        """Copy a remote file to the local host, replacing the target atomically."""
        self._sftp  # noqa: B018 - opens the session and applies default_path
        self._live._download_to(
            remotepath,
            local_target(localpath or None, remotepath),
            callback=callback,
            preserve_mtime=preserve_mtime,
        )

    def get_d(self, remotedir: str, localdir: str, preserve_mtime: bool = False) -> None:
        """Copy the regular files directly inside remotedir to localdir."""
        self._sftp  # noqa: B018
        for entry in self._live.scandir(remotedir):
            if entry.stat.is_file:
                self._live._download_to(
                    posixpath.join(remotedir, entry.name),
                    os.path.join(localdir, entry.name),
                    preserve_mtime=preserve_mtime,
                )

    def get_r(self, remotedir: str, localdir: str, preserve_mtime: bool = False) -> None:
        """Copy a remote tree below localdir, repeating remotedir's own path there."""
        self._sftp  # noqa: B018
        parts = [p for p in posixpath.normpath(remotedir).split("/") if p not in ("", ".", "..")]
        self._live.get_recursive(
            remotedir,
            os.path.join(localdir, *parts),
            follow_symlinks=True,
            preserve_mtime=preserve_mtime,
        )

    def getfo(
        self, remotepath: str, flo: IO[bytes], callback: ProgressCallback | None = None
    ) -> int:
        """Copy a remote file to a file-like object; return the number of bytes."""
        self._sftp  # noqa: B018
        return self._live.getfo(remotepath, flo, callback=callback)

    def put(
        self,
        localpath: str,
        remotepath: str | None = None,
        callback: ProgressCallback | None = None,
        confirm: bool = True,
        preserve_mtime: bool = False,
    ) -> paramiko.SFTPAttributes:
        """Copy a local file to the remote host.

        With ``confirm`` the target is replaced atomically. Without it the file is written
        in place and not looked at again, as servers that consume uploads require.
        """
        remotepath = remotepath or os.path.split(localpath)[1]
        sftp = self._sftp
        self._live.put(
            localpath,
            remotepath,
            callback=callback,
            atomic=confirm,
            confirm=confirm,
            preserve_mtime=preserve_mtime,
        )
        if confirm or preserve_mtime:
            return sftp.stat(remotepath)
        return paramiko.SFTPAttributes()

    def putfo(
        self,
        flo: IO[bytes],
        remotepath: str | None = None,
        file_size: int = 0,
        callback: ProgressCallback | None = None,
        confirm: bool = True,
    ) -> paramiko.SFTPAttributes:
        """Copy a file-like object to remotepath. ``file_size`` is only for the callback."""
        if not remotepath:
            raise TypeError("remotepath must be specified")
        sftp = self._sftp
        report = None if callback is None else (lambda done, _: callback(done, file_size))
        self._live.putfo(flo, remotepath, callback=report, atomic=confirm, confirm=confirm)
        return sftp.stat(remotepath) if confirm else paramiko.SFTPAttributes()

    def put_d(
        self,
        localpath: str,
        remotepath: str,
        confirm: bool = True,
        preserve_mtime: bool = False,
    ) -> None:
        """Copy the regular files directly inside localpath to remotepath."""
        self._put_tree(localpath, remotepath, confirm, preserve_mtime, recurse=False)

    def put_r(
        self,
        localpath: str,
        remotepath: str,
        confirm: bool = True,
        preserve_mtime: bool = False,
    ) -> None:
        """Copy the contents of a local tree to remotepath, which must exist."""
        self._put_tree(localpath, remotepath, confirm, preserve_mtime, recurse=True)

    def _put_tree(
        self, localpath: str, remotepath: str, confirm: bool, preserve_mtime: bool, recurse: bool
    ) -> None:
        self._sftp.stat(remotepath)
        self._live._put_tree(
            localpath,
            remotepath,
            True,
            lambda source, target: self.put(
                source, target, confirm=confirm, preserve_mtime=preserve_mtime
            ),
            recurse=recurse,
        )

    # -- the remote working directory ----------------------------------------------------

    @property
    def pwd(self) -> str:
        """The current remote working directory."""
        return self._sftp.normalize(".")

    def getcwd(self) -> str | None:
        """Return the directory set with chdir, or None if there is none."""
        return self._sftp.getcwd()

    def chdir(self, remotepath: str) -> None:
        """Change the remote working directory."""
        self._sftp.chdir(remotepath)

    cwd = chdir

    @contextlib.contextmanager
    def cd(self, remotepath: str | None = None) -> Iterator[None]:
        """Change the remote directory within a ``with`` block."""
        original = self.pwd
        try:
            if remotepath is not None:
                self.cwd(remotepath)
            yield
        finally:
            self.cwd(original)

    # -- files and directories -----------------------------------------------------------

    def listdir(self, remotepath: str = ".") -> list[str]:
        """Return the names in a directory, sorted."""
        self._sftp  # noqa: B018
        return self._live.listdir(remotepath)

    def listdir_attr(self, remotepath: str = ".") -> list[paramiko.SFTPAttributes]:
        """Return the entries of a directory as SFTPAttributes, sorted by name."""
        return sorted(self._sftp.listdir_attr(remotepath), key=lambda attrs: attrs.filename)

    def stat(self, remotepath: str) -> paramiko.SFTPAttributes:
        """Return attributes, following symlinks."""
        return self._sftp.stat(remotepath)

    def lstat(self, remotepath: str) -> paramiko.SFTPAttributes:
        """Return attributes without following symlinks."""
        return self._sftp.lstat(remotepath)

    def isdir(self, remotepath: str) -> bool:
        """Tell whether remotepath is a directory."""
        return stat_module.S_ISDIR(self._mode(self._sftp.stat, remotepath) or 0)

    def isfile(self, remotepath: str) -> bool:
        """Tell whether remotepath is a regular file."""
        return stat_module.S_ISREG(self._mode(self._sftp.stat, remotepath) or 0)

    def exists(self, remotepath: str) -> bool:
        """Tell whether remotepath exists."""
        return self._mode(self._sftp.stat, remotepath) is not None

    def lexists(self, remotepath: str) -> bool:
        """Tell whether remotepath exists; True for a broken symlink."""
        return self._mode(self._sftp.lstat, remotepath) is not None

    @staticmethod
    def _mode(stat: Callable[[str], paramiko.SFTPAttributes], path: str) -> int | None:
        """Return the mode, or None if the server reports an error for the path."""
        try:
            return stat(path).st_mode or 0
        except OSError as exc:
            if status_code(exc) is None:
                raise  # a lost connection says nothing about the path
            return None

    def mkdir(self, remotepath: str, mode: int = 777) -> None:
        """Create a directory. ``mode`` is written in decimal digits, e.g. ``755``."""
        self._sftp.mkdir(remotepath, mode=int(str(mode), 8))

    def makedirs(self, remotedir: str, mode: int = 777) -> None:
        """Create a directory and missing parents."""
        self._sftp  # noqa: B018
        self._live.makedirs(remotedir, int(str(mode), 8))

    def chmod(self, remotepath: str, mode: int = 777) -> None:
        """Set the mode, written in decimal digits, e.g. ``644``."""
        self._sftp.chmod(remotepath, mode=int(str(mode), 8))

    def chown(self, remotepath: str, uid: int | None = None, gid: int | None = None) -> None:
        """Set the owner, the group or both."""
        if uid is None and gid is None:
            return
        info = self._sftp.stat(remotepath)
        new_uid = info.st_uid if uid is None else uid
        new_gid = info.st_gid if gid is None else gid
        if new_uid is None or new_gid is None:
            raise TransferError("the server did not report the current owner; pass uid and gid")
        self._sftp.chown(remotepath, uid=new_uid, gid=new_gid)

    def normalize(self, remotepath: str) -> str:
        """Return the server's absolute form of a path."""
        return self._sftp.normalize(remotepath)

    def readlink(self, remotelink: str) -> str:
        """Return the target of a symlink as an absolute path."""
        return self._sftp.normalize(self._sftp.readlink(remotelink) or "")

    def remove(self, remotefile: str) -> None:
        """Delete a file."""
        self._sftp.remove(remotefile)

    unlink = remove

    def rmdir(self, remotepath: str) -> None:
        """Delete an empty directory."""
        self._sftp.rmdir(remotepath)

    def rename(self, remote_src: str, remote_dest: str) -> None:
        """Rename a file or directory."""
        self._sftp.rename(remote_src, remote_dest)

    def symlink(self, remote_src: str, remote_dest: str) -> None:
        """Create the symlink remote_dest pointing to remote_src."""
        self._sftp.symlink(remote_src, remote_dest)

    def truncate(self, remotepath: str, size: int) -> int | None:
        """Change the size of a file and return the new size."""
        self._sftp.truncate(remotepath, size)
        return self._sftp.stat(remotepath).st_size

    def open(self, remote_file: str, mode: str = "r", bufsize: int = -1) -> paramiko.SFTPFile:
        """Open a remote file and return paramiko's file object."""
        return self._sftp.open(remote_file, mode=mode, bufsize=bufsize)

    def walktree(
        self,
        remotepath: str,
        fcallback: PathCallback,
        dcallback: PathCallback,
        ucallback: PathCallback,
        recurse: bool = True,
    ) -> None:
        """Call one callback per file, directory and other entry, depth first."""
        for name in self.listdir(remotepath):
            path = posixpath.join(remotepath, name)
            _dispatch(self._sftp.stat(path).st_mode or 0, path, fcallback, dcallback, ucallback)
            if recurse and self.isdir(path):
                self.walktree(path, fcallback, dcallback, ucallback)

    def execute(self, command: str) -> list[bytes]:
        """Run a command; return its output lines, or its error output if there are none."""
        channel = self._transport.open_session()
        try:
            channel.exec_command(command)
            output: list[bytes] = channel.makefile("rb", -1).readlines()
            if output:
                return output
            errors: list[bytes] = channel.makefile_stderr("rb", -1).readlines()
            return errors
        finally:
            channel.close()

    # -- information ---------------------------------------------------------------------

    @property
    def sftp_client(self) -> paramiko.SFTPClient:
        """The underlying paramiko SFTPClient."""
        return self._sftp

    @property
    def active_ciphers(self) -> tuple[str, str]:
        """The local and remote ciphers in use."""
        transport: Any = self._transport
        return transport.local_cipher, transport.remote_cipher

    @property
    def active_compression(self) -> tuple[str, str]:
        """The local and remote compression in use."""
        transport: Any = self._transport
        return transport.local_compression, transport.remote_compression

    @property
    def security_options(self) -> paramiko.transport.SecurityOptions:
        """paramiko's security options of the transport."""
        return self._transport.get_security_options()

    @property
    def logfile(self) -> str | bool:
        """The log file name, or False if logging is off."""
        return self._cnopts.log

    @property
    def timeout(self) -> float | None:
        """Seconds to wait for a read or write; None waits forever."""
        channel = self._sftp.get_channel()
        return channel.gettimeout() if channel is not None else None

    @timeout.setter
    def timeout(self, val: float | None) -> None:
        channel = self._sftp.get_channel()
        if channel is not None:
            channel.settimeout(val)

    @property
    def remote_server_key(self) -> paramiko.PKey:
        """The server's host key."""
        return self._transport.get_remote_server_key()


def _private_key(key: str | paramiko.PKey | None, passphrase: str | None) -> paramiko.PKey:
    if isinstance(key, paramiko.PKey):
        return key
    if not key:
        names = ("id_rsa", "id_ecdsa", "id_ed25519")
        found = (os.path.expanduser(f"~/.ssh/{name}") for name in names)
        key = next(filter(os.path.exists, found), None)
        if key is None:
            raise CredentialException("No password or key specified.")
    try:
        return load_private_key(key, passphrase)
    except AuthError as exc:
        if isinstance(exc.__cause__, paramiko.PasswordRequiredException):
            raise paramiko.PasswordRequiredException(str(exc)) from exc
        raise SSHException(str(exc)) from exc


# -- helper functions --------------------------------------------------------------------


def known_hosts() -> str:
    """Return the path of the user's known_hosts file."""
    return os.path.expanduser(os.path.join("~", ".ssh", "known_hosts"))


def st_mode_to_int(val: int) -> int:
    """Return permission bits as decimal digits, e.g. ``0o100644`` gives ``644``."""
    return int(f"{stat_module.S_IMODE(val) & 0o777:o}")


class WTCallbacks:
    """Collects the paths a ``walktree`` reports in ``flist``, ``dlist`` and ``ulist``."""

    def __init__(self) -> None:
        self._flist: list[str] = []
        self._dlist: list[str] = []
        self._ulist: list[str] = []

    def file_cb(self, pathname: str) -> None:
        """Record a regular file."""
        self._flist.append(pathname)

    def dir_cb(self, pathname: str) -> None:
        """Record a directory."""
        self._dlist.append(pathname)

    def unk_cb(self, pathname: str) -> None:
        """Record any other entry."""
        self._ulist.append(pathname)

    @property
    def flist(self) -> list[str]:
        """The files, sorted."""
        return sorted(self._flist)

    @flist.setter
    def flist(self, val: list[str]) -> None:
        self._flist = val

    @property
    def dlist(self) -> list[str]:
        """The directories, sorted."""
        return sorted(self._dlist)

    @dlist.setter
    def dlist(self, val: list[str]) -> None:
        self._dlist = val

    @property
    def ulist(self) -> list[str]:
        """The other entries, sorted."""
        return sorted(self._ulist)

    @ulist.setter
    def ulist(self, val: list[str]) -> None:
        self._ulist = val


def path_advance(thepath: str, sep: str = os.sep) -> Iterator[str]:
    """Yield the leading paths, shortest first: ``/a/b`` gives ``/a`` then ``/a/b``."""
    yield from reversed(list(path_retreat(thepath, sep)))


def path_retreat(thepath: str, sep: str = os.sep) -> Iterator[str]:
    """Yield the leading paths, longest first: ``/a/b`` gives ``/a/b`` then ``/a``."""
    prefix = sep if thepath.startswith(sep) else ""
    parts = [part for part in thepath.split(sep) if part]
    for count in range(len(parts), 0, -1):
        yield prefix + sep.join(parts[:count])


def reparent(newparent: str, oldpath: str) -> str:
    """Return oldpath moved below newparent, even if oldpath is absolute."""
    if oldpath.startswith(("/", "\\")):
        oldpath = "." + oldpath
    return os.path.join(newparent, oldpath)


def walktree(
    localpath: str,
    fcallback: PathCallback,
    dcallback: PathCallback,
    ucallback: PathCallback,
    recurse: bool = True,
) -> None:
    """Walk a local tree, calling one callback per file, directory and other entry."""
    for name in os.listdir(localpath):
        path = os.path.join(localpath, name)
        _dispatch(os.stat(path).st_mode, path, fcallback, dcallback, ucallback)
        if recurse and os.path.isdir(path):
            walktree(path, fcallback, dcallback, ucallback)


def _dispatch(
    mode: int, path: str, on_file: PathCallback, on_dir: PathCallback, on_other: PathCallback
) -> None:
    if stat_module.S_ISDIR(mode):
        on_dir(path)
    elif stat_module.S_ISREG(mode):
        on_file(path)
    else:
        on_other(path)


@contextlib.contextmanager
def cd(localpath: str | None = None) -> Iterator[None]:
    """Change the local directory within a ``with`` block."""
    original = os.getcwd()
    try:
        if localpath is not None:
            os.chdir(localpath)
        yield
    finally:
        os.chdir(original)
