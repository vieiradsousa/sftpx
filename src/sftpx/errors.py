"""Exceptions raised by sftpx.

Errors the server reports about a path are raised as the matching builtin
(``FileNotFoundError``, ``PermissionError``, otherwise ``OSError``).
"""

from __future__ import annotations


class SftpxError(Exception):
    """Base class for errors defined by sftpx."""


class ConnectError(SftpxError, ConnectionError):
    """The connection could not be established.

    ``transient`` tells whether trying again could reasonably help.
    """

    def __init__(self, message: str, *, transient: bool = False) -> None:
        super().__init__(message)
        self.transient = transient


class ConnectionLostError(SftpxError, ConnectionError):
    """An established connection dropped and retrying did not help (or was not safe)."""


class AuthError(SftpxError):
    """No credential was usable, or the server rejected all of them."""


class HostKeyError(SftpxError):
    """The server's host key could not be trusted. No credentials were sent."""

    def __init__(
        self, message: str, *, host: str, port: int, key_type: str, fingerprint: str
    ) -> None:
        super().__init__(message)
        self.host = host
        self.port = port
        self.key_type = key_type
        self.fingerprint = fingerprint


class UnknownHostKeyError(HostKeyError):
    """No known_hosts entry exists for the host."""


class HostKeyMismatchError(HostKeyError):
    """The host is known, but with a different key."""


class RevokedHostKeyError(HostKeyError):
    """The presented key is marked ``@revoked`` in known_hosts."""


class UnsafePathError(SftpxError):
    """Using a path would escape the target directory or write through a symlink."""


class TransferError(SftpxError, OSError):
    """A transfer finished in a state that does not match the source."""


class ChecksumMismatchError(TransferError):
    """Read-back verification found different content."""


class InsecureHostKeyWarning(UserWarning):
    """Emitted whenever host-key verification has been switched off."""
