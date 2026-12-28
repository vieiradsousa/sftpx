"""Real sshd, a connection-cutting proxy and a scriptable paramiko server for the tests."""

from __future__ import annotations

import contextlib
import getpass
import os
import socket
import subprocess
import threading
import time
from pathlib import Path

import paramiko

SSHD = "/usr/sbin/sshd"
USER = getpass.getuser()


def keygen(path: Path, kind: str, passphrase: str = "") -> Path:
    bits = ["-b", "2048"] if kind == "rsa" else []
    subprocess.run(
        ["ssh-keygen", "-q", "-t", kind, *bits, "-N", passphrase, "-C", "test", "-f", str(path)],
        check=True,
    )
    return path


def public(path: Path) -> str:
    """Return "type base64" of a public key."""
    return " ".join(Path(f"{path}.pub").read_text().split()[:2])


class Sshd:
    """An unprivileged sshd on 127.0.0.1 with its own config, keys and authorized_keys."""

    def __init__(self, base: Path, host_keys: list[Path], authorized: list[Path]) -> None:
        self.base = base
        self.host_keys = host_keys
        self.port = 0
        self.process: subprocess.Popen[bytes] | None = None
        base.mkdir(exist_ok=True)
        # Relative remote paths must never end up in the real home directory.
        self.start_dir = base / "start"
        self.start_dir.mkdir(exist_ok=True)
        self.authorized = base / "authorized_keys"
        self.authorized.write_text("".join(public(k) + "\n" for k in authorized))
        self.start()

    def start(self) -> None:
        for _ in range(5):
            port = self.port
            if not port:
                with socket.socket() as probe:
                    probe.bind(("127.0.0.1", 0))
                    port = probe.getsockname()[1]
            config = self.base / "sshd_config"
            config.write_text(
                f"ListenAddress 127.0.0.1:{port}\n"
                + "".join(f"HostKey {key}\n" for key in self.host_keys)
                + f"AuthorizedKeysFile {self.authorized}\n"
                "PidFile none\nStrictModes no\nUsePAM no\nPasswordAuthentication no\n"
                "KbdInteractiveAuthentication no\nMaxStartups 100\n"
                f"Subsystem sftp internal-sftp -d {self.start_dir}\n"
            )
            # OpenSSH 9.8+ blocks addresses with many failed logins, which these tests cause.
            plain = config.read_text()
            config.write_text(plain + "PerSourcePenalties no\n")
            if subprocess.run([SSHD, "-t", "-f", str(config)], capture_output=True).returncode:
                config.write_text(plain)
            with (self.base / "sshd.log").open("ab") as log:
                self.process = subprocess.Popen(
                    [SSHD, "-D", "-e", "-f", str(config)], stdin=subprocess.DEVNULL, stderr=log
                )
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and self.process.poll() is None:
                with contextlib.suppress(OSError):
                    socket.create_connection(("127.0.0.1", port), 1).close()
                    self.port = port
                    return
                time.sleep(0.02)
            self.stop()
        raise RuntimeError((self.base / "sshd.log").read_text())

    def stop(self) -> None:
        if self.process is not None:
            self.process.terminate()
            self.process.wait(10)
            self.process = None

    def known_hosts_line(self, key: Path | None = None) -> str:
        return f"[127.0.0.1]:{self.port} {public(key or self.host_keys[0])}\n"


class CutProxy:
    """Forwards to a port and cuts the n-th connection after a number of bytes.

    ``cuts`` holds one ``(direction, bytes)`` per connection, direction "up" (client to
    server) or "down"; connections beyond the list are not cut. Zero bytes refuses service.
    """

    def __init__(self, target_port: int, cuts: list[tuple[str, int]]) -> None:
        self.target_port = target_port
        self.cuts = cuts
        self.connections = 0
        self.bytes = {"up": 0, "down": 0}
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            cut = self.cuts[self.connections] if self.connections < len(self.cuts) else None
            self.connections += 1
            if cut is not None and cut[1] == 0:
                client.close()
                continue
            server = socket.create_connection(("127.0.0.1", self.target_port))
            for direction, source, sink in (("up", client, server), ("down", server, client)):
                limit = cut[1] if cut is not None and cut[0] == direction else None
                threading.Thread(
                    target=self._pump, args=(direction, source, sink, limit), daemon=True
                ).start()

    def _pump(
        self, direction: str, source: socket.socket, sink: socket.socket, limit: int | None
    ) -> None:
        passed = 0
        try:
            while data := source.recv(65536):
                if limit is not None and passed + len(data) >= limit:
                    sink.sendall(data[: limit - passed])
                    break
                sink.sendall(data)
                passed += len(data)
                self.bytes[direction] += len(data)
        except OSError:
            pass
        for end in (source, sink):
            with contextlib.suppress(OSError):
                end.shutdown(socket.SHUT_RDWR)
            end.close()

    def close(self) -> None:
        self.listener.close()


class LocalFiles(paramiko.SFTPServerInterface):
    """Serves a directory. Subclasses override single operations to misbehave."""

    root: Path

    def _path(self, path: str) -> str:
        return str(self.root) + self.canonicalize(path)

    @staticmethod
    def _try(operation, *args):
        try:
            result = operation(*args)
        except OSError as exc:
            return paramiko.SFTPServer.convert_errno(exc.errno)
        return paramiko.SFTP_OK if result is None else result

    def list_folder(self, path):
        def build():
            folder = Path(self._path(path))
            return [paramiko.SFTPAttributes.from_stat(p.lstat(), p.name) for p in folder.iterdir()]

        return self._try(build)

    def stat(self, path):
        return self._try(lambda: paramiko.SFTPAttributes.from_stat(os.stat(self._path(path))))

    def lstat(self, path):
        return self._try(lambda: paramiko.SFTPAttributes.from_stat(os.lstat(self._path(path))))

    def open(self, path, flags, attr):
        def build():
            fd = os.open(self._path(path), flags, 0o644)
            writable = flags & (os.O_WRONLY | os.O_RDWR)
            file = os.fdopen(fd, "r+b" if writable else "rb", buffering=0)
            handle = paramiko.SFTPHandle(flags)
            handle.readfile = handle.writefile = file
            handle.stat = lambda: paramiko.SFTPAttributes.from_stat(os.fstat(file.fileno()))
            handle.chattr = lambda attr: self._setattr(file.fileno(), attr)
            return handle

        return self._try(build)

    @staticmethod
    def _setattr(target, attr):
        if attr.st_size is not None:
            os.truncate(target, attr.st_size)
        if attr.st_mode is not None:
            os.chmod(target, attr.st_mode)
        return paramiko.SFTP_OK

    def remove(self, path):
        return self._try(os.remove, self._path(path))

    def rename(self, oldpath, newpath):
        # Standard SFTP v3: refuse to overwrite. posix-rename stays unsupported.
        if os.path.lexists(self._path(newpath)):
            return paramiko.SFTP_FAILURE
        return self._try(os.rename, self._path(oldpath), self._path(newpath))

    def mkdir(self, path, attr):
        return self._try(os.mkdir, self._path(path))


class PythonServer:
    """A paramiko SFTP server that accepts the password "s3cret-password"."""

    password = "s3cret-password"

    def __init__(self, files: type[LocalFiles], host_key: paramiko.PKey) -> None:
        self.files = files
        self.host_key = host_key
        self.auth_attempts: list[str] = []
        self.transports: list[paramiko.Transport] = []
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        outer = self

        class Auth(paramiko.ServerInterface):
            def check_auth_password(self, username, password):
                outer.auth_attempts.append(password)
                good = password == outer.password
                return paramiko.AUTH_SUCCESSFUL if good else paramiko.AUTH_FAILED

            def get_allowed_auths(self, username):
                return "password"

            def check_channel_request(self, kind, chanid):
                return paramiko.OPEN_SUCCEEDED

        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            transport = paramiko.Transport(client)
            self.transports.append(transport)
            transport.add_server_key(self.host_key)
            transport.set_subsystem_handler("sftp", paramiko.SFTPServer, self.files)
            with contextlib.suppress(Exception):
                transport.start_server(event=threading.Event(), server=Auth())

    def known_hosts_line(self) -> str:
        key = self.host_key
        return f"[127.0.0.1]:{self.port} {key.get_name()} {key.get_base64()}\n"

    def close(self) -> None:
        self.listener.close()
        for transport in self.transports:
            transport.close()
