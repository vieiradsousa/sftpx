"""Opening a verified, authenticated paramiko transport."""

from __future__ import annotations

import contextlib
import errno
import logging
import os
import socket
from collections.abc import Callable
from dataclasses import dataclass, field

import paramiko
from paramiko.agent import AgentSSH
from paramiko.ssh_exception import IncompatiblePeer

from .errors import AuthError, ConnectError
from .hostkeys import HostKeyPolicy, order_algorithms

TOO_MANY_KEYS = (
    "the server closed the connection, perhaps after too many keys; "
    "pass the right one with key_file="
)

log = logging.getLogger("sftpx")

_TRANSIENT_ERRNOS = {
    errno.ECONNREFUSED,
    errno.ECONNRESET,
    errno.ECONNABORTED,
    errno.EPIPE,
    errno.ETIMEDOUT,
    errno.EHOSTUNREACH,
    errno.ENETUNREACH,
    errno.ENETDOWN,
}


@dataclass
class ConnectParams:
    """Everything needed to (re)connect. Secrets are left out of ``repr``."""

    host: str
    port: int
    username: str
    policy: Callable[[], HostKeyPolicy]
    password: str | None = field(default=None, repr=False)
    keys: list[paramiko.PKey] = field(default_factory=list, repr=False)
    agent: bool = False
    connect_timeout: float = 30.0
    timeout: float | None = 60.0
    keepalive: int = 30
    compress: bool = False
    configure: Callable[[paramiko.Transport], None] | None = None


def load_private_key(path: str | os.PathLike[str], passphrase: str | None) -> paramiko.PKey:
    """Load an Ed25519, ECDSA or RSA private key in any format paramiko reads."""
    filename = os.path.expanduser(os.fspath(path))
    classes: tuple[type[paramiko.PKey], ...] = (
        paramiko.Ed25519Key,
        paramiko.ECDSAKey,
        paramiko.RSAKey,
    )
    for cls in classes:
        try:
            return cls.from_private_key_file(filename, password=passphrase)
        except OSError:
            raise
        except paramiko.PasswordRequiredException as exc:
            raise AuthError(f"private key {filename} is encrypted; pass its passphrase") from exc
        except Exception as exc:
            # Each class signals "not my format" differently across paramiko versions.
            log.debug("%s is not usable as %s (%s)", filename, cls.__name__, type(exc).__name__)
    raise AuthError(
        f"could not load private key {filename}: the passphrase is wrong, or it is not an "
        "Ed25519, ECDSA or RSA private key"
    )


def open_transport(params: ConnectParams) -> paramiko.Transport:
    """Connect, check the host key, then authenticate (in that order)."""
    where = f"{params.host}:{params.port}"
    policy = params.policy()
    try:
        sock = socket.create_connection((params.host, params.port), params.connect_timeout)
    except socket.gaierror as exc:
        raise ConnectError(
            f"could not resolve {params.host!r}: {exc}", transient=exc.errno == socket.EAI_AGAIN
        ) from exc
    except OSError as exc:
        transient = isinstance(exc, TimeoutError) or exc.errno in _TRANSIENT_ERRNOS
        raise ConnectError(f"could not connect to {where}: {exc}", transient=transient) from exc

    try:
        transport = paramiko.Transport(sock)
    except BaseException:
        sock.close()
        raise
    try:
        transport.banner_timeout = params.connect_timeout
        transport.auth_timeout = params.connect_timeout
        options = transport.get_security_options()
        options.key_types = tuple(
            order_algorithms(options.key_types, policy.known_types(params.host, params.port))
        )
        transport.use_compression(params.compress)
        if params.configure is not None:
            params.configure(transport)
        blob = _handshake(transport, params, where)
        policy.verify(params.host, params.port, blob)
        _authenticate(transport, params, where)
        transport.set_keepalive(params.keepalive)
    except BaseException:
        transport.close()
        raise
    return transport


def _handshake(transport: paramiko.Transport, params: ConnectParams, where: str) -> bytes:
    try:
        transport.start_client(timeout=params.connect_timeout)
        # start_client returns quietly on timeout; without a key this raises SSHException.
        return transport.get_remote_server_key().asbytes()
    except IncompatiblePeer as exc:
        raise ConnectError(f"no common algorithms with {where}: {exc}") from exc
    except (EOFError, OSError) as exc:
        raise ConnectError(f"{where} dropped the SSH handshake: {exc}", transient=True) from exc
    except paramiko.SSHException as exc:
        text = str(exc)
        # paramiko has no separate types for these; a bad signature must stay permanent.
        transient = any(s in text for s in ("banner", "Negotiation failed", "No existing session"))
        raise ConnectError(
            f"SSH handshake with {where} failed: {text}", transient=transient
        ) from exc


class _Agent(paramiko.Agent):
    """The running ssh-agent. paramiko's own class waits for an answer without a limit."""

    def __init__(self, timeout: float) -> None:
        AgentSSH.__init__(self)
        self._socket: socket.socket | None = None
        path = os.environ.get("SSH_AUTH_SOCK")
        if not path:
            return
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.settimeout(timeout)
        try:
            conn.connect(path)
            self._connect(conn)  # type: ignore[attr-defined]
        except TimeoutError as exc:
            conn.close()
            raise AuthError(agent_timeout(timeout)) from exc
        except (OSError, paramiko.SSHException) as exc:
            conn.close()
            log.info("ssh-agent is not usable: %s", exc)
        else:
            # paramiko's transport thread signs, and auth_timeout limits how long we wait.
            conn.settimeout(None)
            self._socket = conn

    def close(self) -> None:
        if self._socket is not None:
            # Wakes the transport thread if the agent never answered a signing request;
            # closing alone does not do that everywhere.
            with contextlib.suppress(OSError):
                self._socket.shutdown(socket.SHUT_RDWR)
        super().close()


def agent_timeout(timeout: float) -> str:
    return f"ssh-agent did not answer within {timeout:g} s; pass key_file= or password= instead"


def _authenticate(transport: paramiko.Transport, params: ConnectParams, where: str) -> None:
    keys = list(params.keys)
    agent = _Agent(params.connect_timeout) if params.agent else None
    tried: list[str] = []
    try:
        if agent is not None:
            keys.extend(agent.get_keys())
        for key in keys:
            tried.append(f"{key.get_name()} key")
            try:
                transport.auth_publickey(params.username, key)
            except paramiko.AuthenticationException:
                if not transport.is_active():
                    break
            if transport.is_authenticated():
                return
        # After a key this is either the fallback or the second factor.
        if params.password is not None and transport.is_active():
            tried.append("password")
            with contextlib.suppress(paramiko.AuthenticationException):
                transport.auth_password(params.username, params.password)
            if transport.is_authenticated():
                return
    except (paramiko.SSHException, EOFError, OSError) as exc:
        raise ConnectError(
            f"{where} dropped the connection during authentication ({type(exc).__name__})"
        ) from exc
    finally:
        if agent is not None:
            agent.close()
    detail = (
        f"tried: {', '.join(tried)}"
        if tried
        else "no credentials to try: pass password=, key_file= or pkey=, or load a key "
        "into ssh-agent"
    )
    if len(tried) > 1 and not transport.is_active():
        detail += f"; {TOO_MANY_KEYS}"
    raise AuthError(f"authentication as {params.username!r} on {where} failed ({detail})")
