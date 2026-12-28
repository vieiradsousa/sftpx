"""The few SFTP protocol details paramiko does not expose.

Everything here relies on paramiko internals. Keeping them in one small class makes a
future incompatibility easy to find.
"""

from __future__ import annotations

import contextlib
import struct
import threading
from collections import deque
from collections.abc import Iterator
from typing import Any

import paramiko
from paramiko.sftp import (
    CMD_DATA,
    CMD_EXTENDED,
    CMD_INIT,
    CMD_READ,
    CMD_STATUS,
    CMD_VERSION,
    SFTP_OP_UNSUPPORTED,
    SFTPError,
    int64,
)

from ._common import CHUNK

READ_WINDOW = 8 * 1024 * 1024
_VERSION = 3


class _Replies:
    """Receives the answers to read requests; paramiko calls ``_async_response``."""

    def __init__(self) -> None:
        self.pending: set[int] = set()
        self.arrived: dict[int, tuple[int, Any]] = {}

    def _async_response(self, kind: int, message: Any, number: int) -> None:
        self.pending.discard(number)
        self.arrived[number] = (kind, message)


class WireClient(paramiko.SFTPClient):
    """SFTPClient that remembers server extensions and numeric status codes."""

    extensions: frozenset[bytes] = frozenset()

    def __init__(self, sock: paramiko.Channel) -> None:
        self._send_lock = threading.Lock()
        self._sender: int | None = None
        self._deferred: deque[tuple[int, Any]] = deque()
        # One per open file: a transfer may run inside the callback of another one.
        self._replies: dict[paramiko.SFTPFile, _Replies] = {}
        super().__init__(sock)

    def _send_version(self) -> int:
        message = paramiko.Message()
        message.add_int(_VERSION)
        self._send_packet(CMD_INIT, message)
        kind, data = self._read_packet()  # type: ignore[attr-defined]
        if kind != CMD_VERSION:
            raise SFTPError("Incompatible sftp protocol")
        reply = paramiko.Message(data[4:])
        names = set()
        while reply.get_remainder():
            names.add(reply.get_binary())
            reply.get_binary()
        self.extensions = frozenset(names)
        return int(struct.unpack(">I", data[:4])[0])

    def _convert_status(self, msg: Any) -> None:
        start = msg.packet.tell()
        code = msg.get_int()
        msg.packet.seek(start)
        try:
            super()._convert_status(msg)  # type: ignore[misc]
        except OSError as exc:
            exc.sftp_code = code  # type: ignore[attr-defined]
            raise

    def _send_packet(self, t: int, packet: Any) -> None:
        """Send one packet without another thread's bytes in the middle of it.

        paramiko does not lock here, and a large packet goes out in several pieces. sftpx
        sends from one thread, but ``SFTPFile.prefetch`` and ``get`` of paramiko, which
        callers can reach through ``paramiko_client``, send from a second one.
        """
        me = threading.get_ident()
        if self._sender == me:
            # Garbage collection closed a forgotten file while this thread was sending.
            self._deferred.append((t, packet))
            return
        with self._send_lock:
            self._sender = me
            try:
                super()._send_packet(t, packet)  # type: ignore[misc]
                while self._deferred:
                    super()._send_packet(*self._deferred.popleft())  # type: ignore[misc]
            finally:
                self._sender = None

    def request_read(self, handle: paramiko.SFTPFile, offset: int, length: int) -> int:
        """Ask for part of a file without waiting; return the request number."""
        replies = self._replies[handle]
        number: int = self._async_request(  # type: ignore[attr-defined]
            replies, CMD_READ, handle.handle, int64(offset), length
        )
        replies.pending.add(number)
        return number

    def read_reply(self, handle: paramiko.SFTPFile, number: int) -> bytes:
        """Wait for the answer to ``request_read``; empty means end of file."""
        arrived = self._replies[handle].arrived
        while number not in arrived:
            self._read_response()  # type: ignore[attr-defined]
        kind, message = arrived.pop(number)
        if kind == CMD_STATUS:
            try:
                self._convert_status(message)
            except EOFError:
                return b""
        if kind != CMD_DATA:
            raise SFTPError("Expected data")
        return bytes(message.get_string())

    def _collect_replies(self, replies: _Replies) -> None:
        """Receive what is still outstanding, so that later requests stay in step."""
        try:
            while replies.pending:
                self._read_response()  # type: ignore[attr-defined]
        except (EOFError, OSError, paramiko.SSHException, SFTPError):
            self._abort()

    def _abort(self) -> None:
        """Close the channel; the next operation then opens a new connection."""
        with contextlib.suppress(EOFError, OSError, paramiko.SSHException):
            self.channel.close()

    @property
    def channel(self) -> paramiko.Channel:
        channel = self.get_channel()
        assert channel is not None  # noqa: S101 - set by from_transport
        return channel

    @contextlib.contextmanager
    def opened(self, path: str, mode: str) -> Iterator[paramiko.SFTPFile]:
        """Open a remote file for a ``with`` block."""
        with self.open(path, mode) as handle:
            replies = self._replies[handle] = _Replies()
            try:
                yield handle
            except Exception:
                self._collect_replies(replies)
                raise
            except BaseException:
                # Interrupted, perhaps halfway through a reply. Closing the file would read
                # that reply's rest as a new one and hide the interrupt behind an error.
                self._abort()
                raise
            else:
                self._collect_replies(replies)
            finally:
                del self._replies[handle]

    def lacks(self, extension: bytes, exc: OSError) -> bool:
        """Tell whether a failed request means "not supported" rather than a real error."""
        code = status_code(exc)
        return code is not None and (
            code == SFTP_OP_UNSUPPORTED or extension not in self.extensions
        )

    def fsync(self, handle: paramiko.SFTPFile) -> bool:
        """Flush a remote file to disk. Return False if the server cannot do that."""
        name = b"fsync@openssh.com"
        try:
            self._request(CMD_EXTENDED, name, handle.handle)  # type: ignore[attr-defined]
        except OSError as exc:
            if self.lacks(name, exc):
                return False
            raise
        return True


def status_code(exc: BaseException) -> int | None:
    """Return the SFTP status code if the server reported this error, else None."""
    code = getattr(exc, "sftp_code", None)
    return code if isinstance(code, int) else None


def read_range(
    sftp: WireClient, handle: paramiko.SFTPFile, start: int, end: int
) -> Iterator[bytes]:
    """Yield the bytes in [start, end), stopping early at end of file.

    At most READ_WINDOW bytes are requested ahead. Everything is sent and received by the
    calling thread (paramiko's own prefetch sends from a second one). If the caller stops
    early, replies are still on their way; ``WireClient.opened`` collects them on leaving
    its block, so use this only inside such a block.
    """
    queue: deque[tuple[int, int]] = deque()
    position = start
    while position < end or queue:
        while position < end and len(queue) < READ_WINDOW // CHUNK:
            length = min(CHUNK, end - position)
            queue.append((sftp.request_read(handle, position, length), length))
            position += length
        number, length = queue.popleft()
        offset = position - length - sum(size for _, size in queue)
        while length:
            data = sftp.read_reply(handle, number)
            if not data:
                return
            if len(data) > length:
                raise SFTPError("the server sent more data than requested")
            yield data
            # A server may send less than requested; ask again for the rest.
            offset, length = offset + len(data), length - len(data)
            if length:
                number = sftp.request_read(handle, offset, length)
