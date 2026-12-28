from __future__ import annotations

import os
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace

import paramiko
import pytest

import sftpx
from support import SSHD, USER, CutProxy, LocalFiles, PythonServer, Sshd, keygen

FAST = sftpx.RetryPolicy(attempts=3, base_delay=0.01, max_delay=0.02)


@pytest.fixture(autouse=True)
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Keep every test away from the real ~/.ssh and ssh-agent."""
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    return home


@pytest.fixture(scope="session")
def keys(tmp_path_factory: pytest.TempPathFactory) -> SimpleNamespace:
    base = tmp_path_factory.mktemp("keys")
    return SimpleNamespace(
        ed25519=keygen(base / "ed25519", "ed25519"),
        ecdsa=keygen(base / "ecdsa", "ecdsa"),
        rsa=keygen(base / "rsa", "rsa"),
        encrypted=keygen(base / "encrypted", "ed25519", "correct horse"),
        stranger=keygen(base / "stranger", "ed25519"),
        host_ed25519=keygen(base / "host_ed25519", "ed25519"),
        host_rsa=keygen(base / "host_rsa", "rsa"),
    )


@pytest.fixture(scope="session")
def sshd(tmp_path_factory: pytest.TempPathFactory, keys: SimpleNamespace) -> Iterator[Sshd]:
    if not os.path.exists(SSHD):
        pytest.fail(f"{SSHD} is required")
    server = Sshd(
        tmp_path_factory.mktemp("sshd"),
        [keys.host_ed25519, keys.host_rsa],
        [keys.ed25519, keys.ecdsa, keys.rsa, keys.encrypted],
    )
    yield server
    server.stop()


@pytest.fixture
def known_hosts(tmp_path: Path, sshd: Sshd) -> Path:
    path = tmp_path / "known_hosts"
    path.write_text(sshd.known_hosts_line())
    return path


@pytest.fixture
def options(sshd: Sshd, keys: SimpleNamespace, known_hosts: Path) -> dict[str, object]:
    """Keyword arguments that connect to the real sshd."""
    return {
        "port": sshd.port,
        "username": USER,
        "key_file": keys.ed25519,
        "known_hosts": known_hosts,
        "retry": FAST,
    }


@pytest.fixture
def ssh_agent(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[..., None]]:
    """Start a temporary ssh-agent with the given keys and point SSH_AUTH_SOCK at it."""
    with tempfile.TemporaryDirectory(prefix="ag") as folder:  # socket paths must be short
        agents: list[subprocess.Popen[bytes]] = []

        def start(*paths: Path) -> None:
            sock = os.path.join(folder, "s")
            agents.append(
                subprocess.Popen(["ssh-agent", "-D", "-a", sock], stdout=subprocess.DEVNULL)
            )
            while not os.path.exists(sock):
                time.sleep(0.01)
            monkeypatch.setenv("SSH_AUTH_SOCK", sock)
            for path in paths:
                subprocess.run(["ssh-add", "-q", str(path)], check=True)

        yield start
        for agent in agents:
            agent.terminate()
            agent.wait(10)


@pytest.fixture
def slow_sends(monkeypatch):
    """Send small pieces with pauses, so that unlocked senders reliably mix their packets."""
    original = paramiko.Channel.send
    left = [600]

    def send(self, data):
        if left[0] > 0:
            left[0] -= 1
            time.sleep(0.001)
            data = data[:1000]
        return original(self, data)

    monkeypatch.setattr(paramiko.Channel, "send", send)


@pytest.fixture
def client(options: dict[str, object]) -> Iterator[sftpx.SFTPClient]:
    with sftpx.connect("127.0.0.1", **options) as connected:
        yield connected


@pytest.fixture
def remote(tmp_path: Path) -> Path:
    """A directory the server sees at the same absolute path."""
    path = tmp_path / "remote"
    path.mkdir()
    return path


@pytest.fixture
def proxied(
    sshd: Sshd, options: dict[str, object], known_hosts: Path
) -> Iterator[Callable[..., tuple[sftpx.SFTPClient, CutProxy]]]:
    """Connect through a proxy that cuts connections as told."""
    opened: list[object] = []

    def make(cuts: list[tuple[str, int]], **extra: object) -> tuple[sftpx.SFTPClient, CutProxy]:
        proxy = CutProxy(sshd.port, cuts)
        opened.append(proxy)
        line = sshd.known_hosts_line().replace(str(sshd.port), str(proxy.port), 1)
        known_hosts.write_text(line)
        connected = sftpx.connect("127.0.0.1", **{**options, "port": proxy.port, **extra})
        opened.append(connected)
        return connected, proxy

    yield make
    for item in reversed(opened):
        item.close()


@pytest.fixture
def python_server(
    tmp_path: Path, keys: SimpleNamespace
) -> Iterator[Callable[..., tuple[PythonServer, dict[str, object]]]]:
    """Start a paramiko server around a LocalFiles subclass; returns it and options."""
    servers: list[PythonServer] = []

    def make(files: type[LocalFiles]) -> tuple[PythonServer, dict[str, object]]:
        host_key = paramiko.Ed25519Key.from_private_key_file(str(keys.host_ed25519))
        server = PythonServer(files, host_key)
        servers.append(server)
        path = tmp_path / f"known_hosts_{server.port}"
        path.write_text(server.known_hosts_line())
        return server, {
            "port": server.port,
            "username": "tester",
            "password": server.password,
            "known_hosts": path,
            "retry": FAST,
        }

    yield make
    for server in servers:
        server.close()
