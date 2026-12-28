from __future__ import annotations

import asyncio
import base64
import inspect
import logging
import os
import re
import socket
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import pytest

import sftpx
from sftpx import aio
from sftpx.hostkeys import host_label
from support import USER, CutProxy, LocalFiles, Sshd, keygen, public


@pytest.mark.parametrize("kind", ["ed25519", "ecdsa", "rsa"])
def test_key_types(kind, keys, options):
    with sftpx.connect("127.0.0.1", **{**options, "key_file": getattr(keys, kind)}) as client:
        assert client.stat("/").is_dir


def test_encrypted_key(keys, options):
    options["key_file"] = keys.encrypted
    with sftpx.connect("127.0.0.1", **options, passphrase="correct horse") as client:
        assert client.exists("/")
    with pytest.raises(sftpx.AuthError, match="is encrypted"):
        sftpx.connect("127.0.0.1", **options)
    with pytest.raises(sftpx.AuthError, match="passphrase is wrong") as info:
        sftpx.connect("127.0.0.1", **options, passphrase="wrong-secret")
    assert "wrong-secret" not in str(info.value)


def test_agent_is_used_when_nothing_else_is_given(keys, options, ssh_agent):
    del options["key_file"]
    with pytest.raises(sftpx.AuthError, match="no credentials to try"):
        sftpx.connect("127.0.0.1", **options)
    ssh_agent(keys.stranger, keys.ed25519)  # the first one is rejected
    with sftpx.connect("127.0.0.1", **options) as client:
        assert client.exists("/")


@pytest.mark.parametrize("module", [sftpx, aio])
def test_connect_takes_the_constructor_arguments(module):
    client = sftpx.SFTPClient if module is sftpx else aio.AsyncSFTPClient
    expected = inspect.signature(client).parameters
    assert inspect.signature(module.connect).parameters == expected


def connect_with(module, options):
    """Connect and disconnect with the sync or the async client."""
    if module is sftpx:
        sftpx.connect("127.0.0.1", **options).close()
        return

    async def main():
        async with aio.connect("127.0.0.1", **options):
            pass

    del options["retry"]
    asyncio.run(main())


@pytest.mark.parametrize("module", [sftpx, aio])
@pytest.mark.parametrize("stuck_at", ["list", "sign"])
def test_stuck_agent_respects_connect_timeout(module, stuck_at, keys, options, monkeypatch):
    del options["key_file"]
    blob = base64.b64decode(public(keys.ed25519).split()[1])
    body = b"\x0c" + struct.pack(">II", 1, len(blob)) + blob + struct.pack(">I", 0)
    done = threading.Event()

    def serve():
        conn, _ = listener.accept()
        with conn:
            conn.recv(5)
            if stuck_at == "sign":
                conn.sendall(struct.pack(">I", len(body)) + body)
            done.wait(50)

    with (
        tempfile.TemporaryDirectory(prefix="ag") as folder,
        socket.socket(socket.AF_UNIX) as listener,
    ):
        listener.bind(os.path.join(folder, "s"))
        listener.listen()
        monkeypatch.setenv("SSH_AUTH_SOCK", os.path.join(folder, "s"))
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        start = time.monotonic()
        error = sftpx.AuthError if stuck_at == "list" else sftpx.SftpxError
        with pytest.raises(error, match="ssh-agent did not" if stuck_at == "list" else None):
            connect_with(module, {**options, "connect_timeout": 2})
        assert time.monotonic() - start < 10
        done.set()
        thread.join(5)


@pytest.mark.parametrize("module", [sftpx, aio])
def test_too_many_agent_keys(module, options, ssh_agent, tmp_path):
    del options["key_file"]
    ssh_agent(*(keygen(tmp_path / f"k{i}", "ed25519") for i in range(8)))
    with pytest.raises(sftpx.AuthError, match="too many keys; pass the right one with key_file="):
        connect_with(module, options)


def test_rejected_key(keys, options):
    options["key_file"] = keys.stranger
    with pytest.raises(sftpx.AuthError, match="tried: ssh-ed25519 key"):
        sftpx.connect("127.0.0.1", **options)


def test_password_and_secrets_stay_out_of_logs(python_server, tmp_path, caplog):
    class Files(LocalFiles):
        root = tmp_path

    server, options = python_server(Files)
    caplog.set_level(logging.DEBUG)
    with sftpx.connect("127.0.0.1", **options) as client:
        assert client.exists("/")
        text = repr(client) + repr(client._params)
    with pytest.raises(sftpx.AuthError) as info:
        sftpx.connect("127.0.0.1", **{**options, "password": "not-the-password"})
    assert len(server.auth_attempts) == 2  # a rejected password is not retried
    text += str(info.value) + caplog.text
    assert "tester" in text
    assert server.password not in text
    assert "not-the-password" not in text


# -- host keys ---------------------------------------------------------------------------


def server_fingerprint(key: Path) -> str:
    output = subprocess.run(["ssh-keygen", "-lf", f"{key}.pub"], capture_output=True, text=True)
    return output.stdout.split()[1]


def test_unknown_key_message_shows_fingerprint_and_working_fix(options, known_hosts, keys):
    known_hosts.write_text("")
    with pytest.raises(sftpx.UnknownHostKeyError) as info:
        sftpx.connect("127.0.0.1", **options)
    assert server_fingerprint(keys.host_ed25519) == info.value.fingerprint
    assert info.value.fingerprint in str(info.value)
    assert str(known_hosts) in str(info.value)
    # Following the printed instruction must work.
    known_hosts.write_text(str(info.value).splitlines()[-1].strip() + "\n")
    sftpx.connect("127.0.0.1", **options).close()


def test_missing_known_hosts_file(options, tmp_path):
    options["known_hosts"] = tmp_path / "nope"
    with pytest.raises(sftpx.UnknownHostKeyError, match="nope does not exist"):
        sftpx.connect("127.0.0.1", **options)


def test_default_known_hosts_is_the_users(options, sshd, isolated_home):
    del options["known_hosts"]
    with pytest.raises(sftpx.UnknownHostKeyError):
        sftpx.connect("127.0.0.1", **options)
    (isolated_home / ".ssh" / "known_hosts").write_text(sshd.known_hosts_line())
    sftpx.connect("127.0.0.1", **options).close()


def test_changed_key_is_refused_and_the_printed_fix_works(options, known_hosts, sshd, keys):
    known_hosts.write_text(sshd.known_hosts_line(keys.stranger))
    with pytest.raises(sftpx.HostKeyMismatchError) as info:
        sftpx.connect("127.0.0.1", **options)
    message = str(info.value)
    assert server_fingerprint(keys.host_ed25519) in message
    assert server_fingerprint(keys.stranger) in message
    command = next(line for line in message.splitlines() if "ssh-keygen -R" in line)
    subprocess.run(command, shell=True, check=True, capture_output=True)
    with known_hosts.open("a") as handle:
        handle.write(message.splitlines()[-1].strip() + "\n")
    sftpx.connect("127.0.0.1", **options).close()


def test_host_known_only_by_a_key_type_the_server_lost(options, known_hosts, sshd, keys):
    known_hosts.write_text(sshd.known_hosts_line(keys.ecdsa))
    with pytest.raises(sftpx.HostKeyMismatchError):
        sftpx.connect("127.0.0.1", **options)


def test_no_credentials_are_sent_to_an_unverified_server(python_server, tmp_path):
    class Files(LocalFiles):
        root = tmp_path

    server, options = python_server(Files)
    Path(options["known_hosts"]).write_text("")
    with pytest.raises(sftpx.UnknownHostKeyError):
        sftpx.connect("127.0.0.1", **options)
    assert server.auth_attempts == []


def test_key_changed_between_reconnects_is_refused(tmp_path, keys, options, remote):
    server = Sshd(tmp_path / "own", [keys.host_ed25519], [keys.ed25519])
    try:
        Path(options["known_hosts"]).write_text(server.known_hosts_line())
        with sftpx.connect("127.0.0.1", **{**options, "port": server.port}) as client:
            assert client.exists(str(remote))
            server.stop()
            client._transport.close()
            server.host_keys = [keys.stranger]
            server.start()
            with pytest.raises(sftpx.HostKeyMismatchError):
                client.exists(str(remote))
    finally:
        server.stop()


def test_hashed_entry(options, known_hosts):
    subprocess.run(["ssh-keygen", "-H", "-f", str(known_hosts)], check=True, capture_output=True)
    assert known_hosts.read_text().startswith("|1|")
    sftpx.connect("127.0.0.1", **options).close()


def test_known_rsa_key_is_requested_from_a_server_with_several(options, known_hosts, sshd, keys):
    known_hosts.write_text(sshd.known_hosts_line(keys.host_rsa))
    sftpx.connect("127.0.0.1", **options).close()


def test_entry_without_port_does_not_apply(options, known_hosts, keys):
    known_hosts.write_text(f"127.0.0.1 {public(keys.host_ed25519)}\n")
    with pytest.raises(sftpx.UnknownHostKeyError):
        sftpx.connect("127.0.0.1", **options)


def test_revoked_key_wins_over_trusted_line(options, known_hosts, sshd, keys):
    with known_hosts.open("a") as handle:
        handle.write(f"@revoked * {public(keys.host_ed25519)}\n")
    with pytest.raises(sftpx.RevokedHostKeyError, match="REVOKED"):
        sftpx.connect("127.0.0.1", **options)


@pytest.mark.parametrize(
    ("patterns", "host", "trusted"),
    [
        ("*.example.com", "a.example.com", True),
        ("*.example.com", "A.EXAMPLE.com", True),
        ("*.example.com", "example.com", False),
        ("*.example.com,!bad.example.com", "bad.example.com", False),
        ("h?st", "host", True),
        ("h[o]st", "host", False),
        ("other,host", "host", True),
    ],
)
def test_patterns(tmp_path, keys, patterns, host, trusted):
    path = tmp_path / "kh"
    path.write_text(f"# comment\n\ngarbage line\nbad ssh-rsa !!!\n{patterns} {public(keys.rsa)}\n")
    policy = sftpx.hostkeys.KnownHosts(path)
    assert policy.known_types(host, 22) == (["ssh-rsa"] if trusted else [])


def test_label():
    assert host_label("Host", 22) == "host"
    assert host_label("Host", 2222) == "[host]:2222"


def test_disabling_verification_is_explicit_and_warns(options):
    del options["known_hosts"]
    with (
        pytest.warns(sftpx.InsecureHostKeyWarning, match="DISABLED"),
        sftpx.connect(
            "127.0.0.1", **options, insecure_disable_host_key_verification=True
        ) as client,
    ):
        assert client.exists("/")
    with pytest.raises(ValueError, match="exclude each other"):
        sftpx.connect("127.0.0.1", known_hosts="x", insecure_disable_host_key_verification=True)


# -- retrying ----------------------------------------------------------------------------


def test_connect_retries_dropped_handshakes(proxied):
    client, proxy = proxied([("up", 0), ("down", 300)])
    assert client.exists("/")
    assert proxy.connections == 3


def test_connect_gives_up(proxied, sshd):
    proxy = CutProxy(sshd.port, [("up", 0)] * 10)
    try:
        with pytest.raises(sftpx.ConnectError) as info:
            sftpx.connect("127.0.0.1", port=proxy.port, password="x")
        assert info.value.transient
    finally:
        proxy.close()


def test_refused_port_is_transient_and_host_key_errors_are_not_retried(proxied, known_hosts):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    policy = sftpx.RetryPolicy(attempts=1)
    with pytest.raises(sftpx.ConnectError) as info:
        sftpx.connect("127.0.0.1", port=port, password="x", retry=policy)
    assert info.value.transient

    _, proxy = proxied([])
    known_hosts.write_text("")
    with pytest.raises(sftpx.UnknownHostKeyError):
        sftpx.connect("127.0.0.1", port=proxy.port, password="x", known_hosts=known_hosts)
    assert proxy.connections == 2


def test_silent_server_times_out():
    with socket.create_server(("127.0.0.1", 0)) as listener:
        started = time.monotonic()
        with pytest.raises(sftpx.ConnectError) as info:
            sftpx.connect(
                "127.0.0.1",
                port=listener.getsockname()[1],
                password="x",
                connect_timeout=0.3,
                retry=sftpx.RetryPolicy(attempts=1),
            )
    assert info.value.transient
    assert time.monotonic() - started < 5


def test_backoff_grows_and_is_bounded():
    policy = sftpx.RetryPolicy(base_delay=1, max_delay=5)
    for failures, ceiling in [(1, 1), (2, 2), (3, 4), (4, 5), (5000, 5)]:
        assert ceiling / 2 <= policy.delay(failures) <= ceiling
    with pytest.raises(ValueError, match="attempts"):
        sftpx.RetryPolicy(attempts=0)


def test_missing_sftp_subsystem(tmp_path, keys, options):
    server = Sshd(tmp_path / "own", [keys.host_ed25519], [keys.ed25519])
    try:
        server.stop()
        original = server.base / "sshd_config"
        text = re.sub("Subsystem.*\n", "", original.read_text())
        original.write_text(text)
        process = subprocess.Popen(
            ["/usr/sbin/sshd", "-D", "-e", "-f", str(original)], stderr=subprocess.DEVNULL
        )
        try:
            Path(options["known_hosts"]).write_text(server.known_hosts_line())
            with pytest.raises(sftpx.ConnectError, match="refused the sftp subsystem"):
                for _ in range(100):  # until it listens
                    try:
                        sftpx.connect("127.0.0.1", **{**options, "port": server.port})
                    except sftpx.ConnectError as exc:
                        if "refused the sftp" in str(exc):
                            raise
        finally:
            process.terminate()
            process.wait(10)
    finally:
        server.stop()


def test_closed_client(options):
    client = sftpx.connect("127.0.0.1", **options)
    client.close()
    client.close()
    with pytest.raises(sftpx.SftpxError, match="closed"):
        client.listdir()
    assert USER in repr(client)
    deadline = time.monotonic() + 5
    while any("paramiko" in repr(t).lower() for t in threading.enumerate()):
        assert time.monotonic() < deadline
        time.sleep(0.02)
