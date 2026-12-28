"""SFTP client with safe defaults: verified host keys, atomic uploads, verified resume."""

from ._common import DirEntry, FileStat, RetryPolicy, TransferResult, TreeResult
from .client import SFTPClient, connect
from .errors import (
    AuthError,
    ChecksumMismatchError,
    ConnectError,
    ConnectionLostError,
    HostKeyError,
    HostKeyMismatchError,
    InsecureHostKeyWarning,
    RevokedHostKeyError,
    SftpxError,
    TransferError,
    UnknownHostKeyError,
    UnsafePathError,
)

__version__ = "0.1.0"

__all__ = [
    "AuthError",
    "ChecksumMismatchError",
    "ConnectError",
    "ConnectionLostError",
    "DirEntry",
    "FileStat",
    "HostKeyError",
    "HostKeyMismatchError",
    "InsecureHostKeyWarning",
    "RetryPolicy",
    "RevokedHostKeyError",
    "SFTPClient",
    "SftpxError",
    "TransferError",
    "TransferResult",
    "TreeResult",
    "UnknownHostKeyError",
    "UnsafePathError",
    "connect",
]
