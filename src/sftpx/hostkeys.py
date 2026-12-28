"""Host-key verification against OpenSSH known_hosts files.

The same policy objects serve the sync and async clients. Keys are compared as raw
public-key blobs, so the result does not depend on which SSH library parsed them.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import re
import shlex
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Protocol

from .errors import (
    HostKeyMismatchError,
    RevokedHostKeyError,
    UnknownHostKeyError,
)

StrPath = str | os.PathLike[str]
KnownHostsArg = StrPath | Sequence[StrPath] | None

DEFAULT_KNOWN_HOSTS = ("~/.ssh/known_hosts", "/etc/ssh/ssh_known_hosts")

# Signature algorithms that can be used with each public-key type.
_SIGNATURE_ALGORITHMS = {"ssh-rsa": ("rsa-sha2-512", "rsa-sha2-256", "ssh-rsa")}


def fingerprint(blob: bytes) -> str:
    """Return the OpenSSH-style ``SHA256:...`` fingerprint of a public-key blob."""
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii")
    return "SHA256:" + digest.rstrip("=")


def key_type_of(blob: bytes) -> str:
    """Return the key type stored at the start of a public-key blob."""
    length = int.from_bytes(blob[:4], "big")
    return blob[4 : 4 + length].decode("ascii", "replace")


def host_label(host: str, port: int) -> str:
    """Return the name OpenSSH uses for a host in known_hosts."""
    host = host.lower()
    return host if port == 22 else f"[{host}]:{port}"


def order_algorithms(available: Iterable[str], known_types: Sequence[str]) -> list[str]:
    """Move the algorithms matching already-known key types to the front.

    Without this, a server that has several keys may present one that is not in
    known_hosts even though another one is.
    """
    available = list(available)
    wanted = [a for t in known_types for a in _SIGNATURE_ALGORITHMS.get(t, (t,))]
    first = [a for a in wanted if a in available]
    return first + [a for a in available if a not in first]


class HostKeyPolicy(Protocol):
    """What the clients need in order to check a server key."""

    def known_types(self, host: str, port: int) -> list[str]:
        """Return the key types already trusted for the host."""

    def verify(self, host: str, port: int, blob: bytes) -> None:
        """Return if the key is trusted, otherwise raise ``HostKeyError``."""


class NoVerification:
    """Policy used only for ``insecure_disable_host_key_verification=True``."""

    def known_types(self, host: str, port: int) -> list[str]:
        return []

    def verify(self, host: str, port: int, blob: bytes) -> None:
        return None


@dataclass(frozen=True)
class _Entry:
    marker: str
    patterns: tuple[str, ...]
    blob: bytes
    source: str

    def matches(self, name: str) -> bool:
        matched = False
        for pattern in self.patterns:
            negated = pattern.startswith("!")
            if _pattern_matches(pattern[1:] if negated else pattern, name):
                if negated:
                    return False
                matched = True
        return matched


def _pattern_matches(pattern: str, name: str) -> bool:
    if pattern.startswith("|"):
        parts = pattern.split("|")
        if len(parts) != 4 or parts[1] != "1":
            return False
        try:
            salt, expected = base64.b64decode(parts[2]), base64.b64decode(parts[3])
        except (binascii.Error, ValueError):
            return False
        # SHA-1 is fixed by the known_hosts format; it only hides host names.
        return hmac.compare_digest(hmac.new(salt, name.encode(), "sha1").digest(), expected)
    regex = "".join({"*": ".*", "?": "."}.get(c, re.escape(c)) for c in pattern.lower())
    return re.fullmatch(regex, name, re.DOTALL) is not None


def _parse_line(line: str, source: str) -> _Entry | None:
    fields = line.split()
    if not fields or fields[0].startswith("#"):
        return None
    marker = fields.pop(0) if fields[0].startswith("@") else ""
    if len(fields) < 3:
        return None
    try:
        blob = base64.b64decode(fields[2], validate=True)
    except (binascii.Error, ValueError):
        return None
    if key_type_of(blob) != fields[1]:
        return None
    return _Entry(marker, tuple(p for p in fields[0].split(",") if p), blob, source)


class KnownHosts:
    """Trust exactly the keys listed in one or more known_hosts files.

    Supports hashed names, ``[host]:port``, ``*``/``?``/``!`` patterns and ``@revoked``.
    ``@cert-authority`` lines are recognised but not usable (host certificates are not
    supported). With ``None`` the OpenSSH default files are read.
    """

    def __init__(self, paths: KnownHostsArg = None) -> None:
        if paths is None:
            paths = DEFAULT_KNOWN_HOSTS
        elif isinstance(paths, (str, os.PathLike)):
            paths = (paths,)
        self.paths = tuple(os.path.expanduser(os.fspath(p)) for p in paths)
        if not self.paths:
            raise ValueError("known_hosts must name at least one file")
        self._entries: list[_Entry] = []
        self._missing: list[str] = []
        for path in self.paths:
            try:
                with open(path, encoding="utf-8", errors="replace") as handle:
                    for number, line in enumerate(handle, 1):
                        entry = _parse_line(line, f"{path}:{number}")
                        if entry is not None:
                            self._entries.append(entry)
            except FileNotFoundError:
                self._missing.append(path)

    def known_types(self, host: str, port: int) -> list[str]:
        label = host_label(host, port)
        types = [key_type_of(e.blob) for e in self._entries if not e.marker and e.matches(label)]
        return list(dict.fromkeys(types))

    def verify(self, host: str, port: int, blob: bytes) -> None:
        label = host_label(host, port)
        # A revocation applies whether or not its line names the port.
        for entry in self._entries:
            if (
                entry.marker == "@revoked"
                and entry.blob == blob
                and (entry.matches(label) or entry.matches(host.lower()))
            ):
                raise revoked_error(host, port, blob, entry.source)
        known = [e for e in self._entries if not e.marker and e.matches(label)]
        if any(hmac.compare_digest(e.blob, blob) for e in known):
            return
        if known:
            path = known[0].source.rpartition(":")[0]
            raise mismatch_error(host, port, blob, [(e.blob, e.source) for e in known], path)
        notes = [f"{path} does not exist" for path in self._missing]
        if any(e.marker == "@cert-authority" and e.matches(label) for e in self._entries):
            notes.append("a @cert-authority line matches, but host certificates are not supported")
        raise unknown_error(host, port, blob, self.paths, notes)


def revoked_error(host: str, port: int, blob: bytes, source: str) -> RevokedHostKeyError:
    key_type, fp = key_type_of(blob), fingerprint(blob)
    return RevokedHostKeyError(
        f"The host key presented by {host_label(host, port)} is REVOKED.\n"
        f"  presented: {key_type} {fp}\n"
        f"  revoked by: {source}\n"
        "Do not connect. To fix this, the server's administrator must install a new host key.",
        host=host,
        port=port,
        key_type=key_type,
        fingerprint=fp,
    )


def mismatch_error(
    host: str,
    port: int,
    blob: bytes,
    expected: Sequence[tuple[bytes, str]],
    path: str,
) -> HostKeyMismatchError:
    label, key_type, fp = host_label(host, port), key_type_of(blob), fingerprint(blob)
    lines = "\n".join(f"  expected:  {key_type_of(b)} {fingerprint(b)} ({s})" for b, s in expected)
    return HostKeyMismatchError(
        f"The host key for {label} does NOT match the recorded one.\n"
        f"  presented: {key_type} {fp}\n{lines}\n"
        "Someone may be intercepting the connection, or the server's key was replaced.\n"
        "To fix this, get the new fingerprint from the server's administrator over another\n"
        "channel. Only if it equals the presented one, remove the old entry:\n"
        f"  ssh-keygen -R {shlex.quote(label)} -f {shlex.quote(path)}\n"
        "and add this line:\n"
        f"  {label} {key_type} {base64.b64encode(blob).decode('ascii')}",
        host=host,
        port=port,
        key_type=key_type,
        fingerprint=fp,
    )


def unknown_error(
    host: str, port: int, blob: bytes, paths: Sequence[str], notes: Sequence[str] = ()
) -> UnknownHostKeyError:
    label, key_type, fp = host_label(host, port), key_type_of(blob), fingerprint(blob)
    extra = "".join(f"  note:      {note}\n" for note in notes)
    return UnknownHostKeyError(
        f"The host key for {label} is not known.\n"
        f"  presented: {key_type} {fp}\n"
        f"  checked:   {', '.join(paths)}\n{extra}"
        "To fix this, compare the fingerprint with one from the server's administrator (on the\n"
        "server: ssh-keygen -lf /etc/ssh/ssh_host_<type>_key.pub). Only if it is equal, add this\n"
        f"line to {paths[0]}:\n"
        f"  {label} {key_type} {base64.b64encode(blob).decode('ascii')}",
        host=host,
        port=port,
        key_type=key_type,
        fingerprint=fp,
    )
