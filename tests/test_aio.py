from __future__ import annotations

import asyncio
import logging
import os
import subprocess
from pathlib import Path

import asyncssh
import paramiko
import pytest

import sftpx
from sftpx import aio
from support import CutProxy, LocalFiles, public
from test_transfer import MB, leftovers, payload
from test_trees import FILE, FOLLOWED, PLAIN, evil, files_below, make_tree, snapshot  # noqa: F401


@pytest.fixture
def arun(options):
    """Run ``body(client)`` against the real sshd."""
    del options["retry"]

    def run(body, **extra):
        async def main():
            async with aio.connect("127.0.0.1", **{**options, **extra}) as client:
                return await body(client)

        return asyncio.run(main())

    return run


def test_operations(arun, remote):
    base = str(remote)

    async def body(client):
        await client.makedirs(f"{base}/a/b")
        await client.makedirs(f"{base}/a/b")
        with pytest.raises(FileExistsError):
            await client.makedirs(f"{base}/a/b", exist_ok=False)
        (remote / "f").write_bytes(b"12345")
        (remote / "g").write_bytes(b"1")
        assert await client.listdir(base) == ["a", "f", "g"]
        assert (await client.stat(f"{base}/f")).size == 5
        assert (await client.stat(base)).is_dir
        assert not await client.exists(f"{base}/none")
        with pytest.raises(FileNotFoundError, match="none"):
            await client.stat(f"{base}/none")
        with pytest.raises(OSError, match="Failure"):
            await client.rename(f"{base}/f", f"{base}/g")
        await client.rename(f"{base}/f", f"{base}/g", overwrite=True)
        assert (remote / "g").read_bytes() == b"12345"
        await client.remove(f"{base}/g")
        await client.rmdir(f"{base}/a/b")
        return [item async for item in client.walk(base)]

    assert arun(body) == [(base, ["a"], []), (f"{base}/a", [], [])]


@pytest.mark.parametrize("size", [0, 5, 10 * MB + 3])
def test_roundtrip(arun, remote, tmp_path, size):
    (tmp_path / "s").write_bytes(payload(size))
    (remote / "t").write_bytes(b"old")
    (remote / "t").chmod(0o640)

    async def body(client):
        up = await client.put(tmp_path / "s", f"{remote}/t")
        await client.get(f"{remote}/t", tmp_path / "back", preserve_mtime=True)
        return up

    result = arun(body)
    assert (result.size, result.method) == (size, "posix-rename")
    assert (remote / "t").read_bytes() == (tmp_path / "back").read_bytes() == payload(size)
    assert (remote / "t").stat().st_mode & 0o777 == 0o640
    assert leftovers(remote) == leftovers(tmp_path) == []


def test_concurrent_transfers(arun, remote):
    for n in range(20):
        (remote / f"s{n}").write_bytes(payload(100_000, n))

    async def body(client):
        await asyncio.gather(*(client.get(f"{remote}/s{n}", remote / f"t{n}") for n in range(20)))

    arun(body)
    assert all((remote / f"t{n}").read_bytes() == payload(100_000, n) for n in range(20))


def test_interrupted_transfers_leave_the_target_alone(arun, remote, tmp_path):
    (tmp_path / "s").write_bytes(payload(10 * MB))
    (remote / "t").write_bytes(b"old")

    def stop(done, total):
        raise RuntimeError("stop")

    async def body(client):
        with pytest.raises(RuntimeError):
            await client.put(tmp_path / "s", f"{remote}/t", callback=stop)
        with pytest.raises(RuntimeError):
            await client.get(str(tmp_path / "s"), tmp_path / "t", callback=stop)

    arun(body)
    assert (remote / "t").read_bytes() == b"old"
    assert leftovers(remote) == leftovers(tmp_path) == []


@pytest.mark.parametrize("direction", ["up", "down"])
def test_dropped_connection(arun, sshd, known_hosts, remote, tmp_path, direction):
    (tmp_path / "s").write_bytes(payload(10 * MB))
    (remote / "t").write_bytes(b"old")
    proxy = CutProxy(sshd.port, [(direction, 2 * MB)])
    known_hosts.write_text(sshd.known_hosts_line().replace(str(sshd.port), str(proxy.port), 1))

    async def body(client):
        if direction == "up":
            await client.put(tmp_path / "s", f"{remote}/t")
        else:
            await client.get(str(tmp_path / "s"), remote / "t")

    try:
        with pytest.raises(sftpx.ConnectionLostError):
            arun(body, port=proxy.port)
    finally:
        proxy.close()
    assert (remote / "t").read_bytes() == b"old"


@pytest.mark.parametrize("follow", [False, True])
def test_get_recursive(arun, remote, tmp_path, follow):
    make_tree(remote)
    target = tmp_path / "target"
    result = arun(lambda c: c.get_recursive(str(remote), target, follow_symlinks=follow))
    assert files_below(target) == (FOLLOWED if follow else PLAIN)
    assert ("symlink loop" in dict(result.skipped).values()) == follow


def test_put_recursive(arun, remote, tmp_path):
    make_tree(tmp_path / "tree")
    result = arun(lambda c: c.put_recursive(tmp_path / "tree", f"{remote}/new/dir"))
    assert files_below(remote / "new/dir") == PLAIN
    assert len(result.skipped) == 5


# -- same host-key policy as the sync client ---------------------------------------------


async def nothing(client):
    assert await client.exists("/")


@pytest.mark.parametrize("kind", ["ed25519", "ecdsa", "rsa"])
def test_key_types(arun, keys, kind):
    arun(nothing, key_file=getattr(keys, kind))


def test_host_keys(arun, known_hosts, sshd, keys):
    good = sshd.known_hosts_line()
    known_hosts.write_text("")
    with pytest.raises(sftpx.UnknownHostKeyError, match="SHA256:"):
        arun(nothing)
    known_hosts.write_text(sshd.known_hosts_line(keys.stranger))
    with pytest.raises(sftpx.HostKeyMismatchError, match="SHA256:"):
        arun(nothing)
    known_hosts.write_text(f"{good}@revoked * {public(keys.host_ed25519)}\n")
    with pytest.raises(sftpx.RevokedHostKeyError):
        arun(nothing)
    known_hosts.write_text(sshd.known_hosts_line(keys.host_rsa))
    arun(nothing)
    known_hosts.write_text(good)
    subprocess.run(["ssh-keygen", "-H", "-f", str(known_hosts)], check=True, capture_output=True)
    arun(nothing)
    known_hosts.write_text("")
    with pytest.warns(sftpx.InsecureHostKeyWarning):
        arun(nothing, known_hosts=None, insecure_disable_host_key_verification=True)


def test_ssh_config_cannot_weaken_the_policy(arun, isolated_home, known_hosts):
    (isolated_home / ".ssh/config").write_text("Host *\n  StrictHostKeyChecking no\n")
    known_hosts.write_text("")
    with pytest.raises(sftpx.UnknownHostKeyError):
        arun(nothing)


def test_credentials(arun, keys, python_server, tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    with pytest.raises(sftpx.AuthError):
        arun(nothing, key_file=keys.stranger)
    with pytest.raises(sftpx.AuthError):
        arun(nothing, key_file=keys.encrypted)
    with pytest.raises(sftpx.AuthError):
        arun(nothing, key_file=keys.encrypted, passphrase="wrong-secret")
    arun(nothing, key_file=keys.encrypted, passphrase="correct horse")

    server, options = python_server(type("Files", (LocalFiles,), {"root": tmp_path}))
    del options["retry"]
    arun(nothing, key_file=None, **options)
    client = aio.connect("127.0.0.1", **options)
    assert server.password not in caplog.text + repr(client)
    assert "wrong-secret" not in caplog.text
    Path(options["known_hosts"]).write_text("")
    with pytest.raises(sftpx.UnknownHostKeyError):
        arun(nothing, key_file=None, **options)
    assert len(server.auth_attempts) == 1


def test_unopened_client():
    with pytest.raises(sftpx.SftpxError, match="async with"):
        asyncio.run(aio.connect("127.0.0.1").listdir())


# -- servers that lack extensions or are hostile -----------------------------------------


@pytest.mark.parametrize("operation", ["put", "rename"])
def test_failed_restore_names_both_files(python_server, remote, tmp_path, operation):
    class Files(LocalFiles):
        root = remote

        def rename(self, oldpath, newpath):
            if newpath == "/t":
                return paramiko.SFTP_PERMISSION_DENIED
            return LocalFiles.rename(self, oldpath, newpath)

    _, options = python_server(Files)
    del options["retry"]
    (remote / "t").write_bytes(b"old")
    (remote / "n").write_bytes(b"new")
    (tmp_path / "s").write_bytes(b"new")

    async def main():
        async with aio.connect("127.0.0.1", **options) as client:
            if operation == "put":
                await client.put(tmp_path / "s", "/t")
            else:
                await client.rename("/n", "/t", overwrite=True)

    with pytest.raises(sftpx.TransferError) as info:
        asyncio.run(main())
    files = {path.read_bytes(): path.name for path in remote.iterdir()}
    assert set(files) == {b"old", b"new"}
    assert files[b"old"] in str(info.value)
    assert files[b"new"] in str(info.value)


@pytest.mark.parametrize("agent", [None, True])
def test_agent_keys_are_used(arun, keys, ssh_agent, agent):
    async def body(client):
        return await client.exists("/")

    with pytest.raises(sftpx.AuthError, match="no credentials to try"):
        arun(body, key_file=None, agent=agent)
    ssh_agent(keys.stranger, keys.ed25519)
    assert arun(body, key_file=None, agent=agent)
    with pytest.raises(sftpx.AuthError):
        arun(body, key_file=None, agent=False)


def test_gss_is_off_because_it_skips_the_host_key(arun, monkeypatch):
    """With gssapi installed, asyncssh offers key exchange that never checks known_hosts."""
    made = []

    class FakeGSS:
        mechs = (b"mech",)

        def __init__(self, *args):
            made.append(args)
            raise asyncssh.gss.GSSError(0, 0)

    monkeypatch.setattr(asyncssh.connection, "GSSClient", FakeGSS)

    async def body(client):
        return await client.exists("/")

    assert arun(body)
    assert made == []


def test_fallback_rename(python_server, remote, tmp_path):
    _, options = python_server(type("Files", (LocalFiles,), {"root": remote}))
    del options["retry"]
    (tmp_path / "s").write_bytes(b"new")

    async def main():
        async with aio.connect("127.0.0.1", **options) as client:
            return [(await client.put(tmp_path / "s", "/t")).method for _ in range(2)]

    assert asyncio.run(main()) == ["rename", "backup-rename"]
    assert os.listdir(remote) == ["t"]


@pytest.mark.parametrize("name", ["../escaped", "/tmp/sftpx-escaped", "a/b", ""])
def test_malicious_names_abort(evil, tmp_path, name):  # noqa: F811
    sync = evil(lambda path: [(name, FILE)])
    params = sync._params
    target = tmp_path / "target"
    target.mkdir()
    before = snapshot(tmp_path)

    async def main():
        async with aio.connect(
            "127.0.0.1",
            port=params.port,
            username="tester",
            password=params.password,
            known_hosts=tmp_path / f"known_hosts_{params.port}",
        ) as client:
            await client.get_recursive("/", target)

    with pytest.raises(sftpx.UnsafePathError):
        asyncio.run(main())
    assert snapshot(tmp_path) == before
