from __future__ import annotations

import contextlib
import errno
import hashlib
import io
import os
import random
import stat
import time

import paramiko
import pytest

import sftpx
from sftpx import _wire
from sftpx._common import resumable_temp
from support import LocalFiles

MB = 1024 * 1024


def payload(size: int, seed: int = 1) -> bytes:
    return random.Random(seed).randbytes(size)


def leftovers(folder) -> list[str]:
    return [name for name in os.listdir(folder) if "sftpx" in name]


# -- basic operations --------------------------------------------------------------------


def test_metadata_operations(client, remote):
    base = str(remote)
    client.mkdir(f"{base}/a", 0o700)
    assert stat.S_IMODE((remote / "a").stat().st_mode) == 0o700
    client.makedirs(f"{base}/x/y/z")
    client.makedirs(f"{base}/x/y/z")
    with pytest.raises(FileExistsError):
        client.makedirs(f"{base}/x/y/z", exist_ok=False)
    (remote / "f").write_bytes(b"12345")
    (remote / "link").symlink_to("f")
    assert client.stat(f"{base}/link").size == 5
    assert client.lstat(f"{base}/link").is_symlink
    assert client.listdir(base) == ["a", "f", "link", "x"]
    with pytest.raises(NotADirectoryError):
        client.makedirs(f"{base}/f/sub")
    client.chmod(f"{base}/f", 0o600)
    assert client.stat(f"{base}/f").mode == stat.S_IFREG | 0o600
    client.rename(f"{base}/f", f"{base}/g")
    assert not client.exists(f"{base}/f")
    assert client.exists(f"{base}/g")
    assert not client.exists(f"{base}/link")  # dangling now
    (remote / "h").write_bytes(b"new")
    with pytest.raises(OSError, match="Failure"):
        client.rename(f"{base}/h", f"{base}/g")
    client.rename(f"{base}/h", f"{base}/g", overwrite=True)
    assert (remote / "g").read_bytes() == b"new"
    client.remove(f"{base}/g")
    client.rmdir(f"{base}/a")
    assert client.listdir(base) == ["link", "x"]
    assert client.realpath(f"{base}/x/../x") == os.path.realpath(remote / "x")


def test_walk_can_be_pruned_and_ignores_symlinked_directories(client, remote):
    for name in ("a/deep", "b/deep"):
        (remote / name).mkdir(parents=True)
        (remote / name / "file").touch()
    (remote / "loop").symlink_to(".")
    seen = {}
    for directory, dirs, files in client.walk(str(remote)):
        seen[os.path.relpath(directory, remote)] = files
        if "b" in dirs:
            dirs.remove("b")
    assert seen == {".": ["loop"], "a": [], "a/deep": ["file"]}


def test_errors_name_the_path(client, remote):
    with pytest.raises(FileNotFoundError, match="missing"):
        client.stat(f"{remote}/missing")
    (remote / "locked").mkdir(mode=0o000)
    with pytest.raises(PermissionError, match="locked"):
        client.listdir(f"{remote}/locked")
    with pytest.raises(PermissionError):
        client.exists(f"{remote}/locked/file")
    with pytest.raises(FileNotFoundError):
        client.put(__file__, f"{remote}/no/such/dir")


# -- put and get -------------------------------------------------------------------------


@pytest.mark.parametrize("size", [0, 1, 32768, 32769, 20 * MB + 7])
@pytest.mark.parametrize("verify", [False, True])
def test_roundtrip(client, remote, tmp_path, size, verify):
    data = payload(size)
    source = tmp_path / "source"
    source.write_bytes(data)
    seen = []
    up = client.put(
        source,
        f"{remote}/t",
        verify=verify,
        callback=lambda done, total: seen.append((done, total)),
    )
    assert (remote / "t").read_bytes() == data
    assert up.size == size
    assert up.method == "posix-rename"
    assert up.sha256 == (hashlib.sha256(data).hexdigest() if verify else None)
    assert seen == sorted(seen)
    assert not size or seen[-1] == (size, size)
    down = client.get(f"{remote}/t", tmp_path / "back", verify=verify)
    assert (tmp_path / "back").read_bytes() == data
    assert (down.size, down.sha256) == (size, up.sha256)
    assert leftovers(remote) == leftovers(tmp_path) == []


def test_file_objects(client, remote):
    data = payload(100_000)
    source = io.BytesIO(b"skip" + data)
    source.seek(4)
    assert client.putfo(source, f"{remote}/t", verify=True).size == len(data)
    assert (remote / "t").read_bytes() == data
    client.putfo(io.BytesIO(data), f"{remote}/part", size=10)
    assert (remote / "part").read_bytes() == data[:10]
    with pytest.raises(sftpx.TransferError, match="ended after"):
        client.putfo(io.BytesIO(data), f"{remote}/part", size=len(data) + 1)
    with pytest.raises(TypeError, match="binary"):
        client.putfo(io.StringIO("text"), f"{remote}/part")
    assert (remote / "part").read_bytes() == data[:10]
    assert leftovers(remote) == []
    sink = io.BytesIO()
    assert client.getfo(f"{remote}/t", sink) == len(data)
    assert sink.getvalue() == data


def test_unseekable_source(client, remote):
    reader, writer = os.pipe()
    os.write(writer, b"through a pipe")
    os.close(writer)
    with os.fdopen(reader, "rb") as source:
        assert client.putfo(source, f"{remote}/t", verify=True).size == 14
    assert (remote / "t").read_bytes() == b"through a pipe"


def test_modes_times_and_symlinks(client, remote, tmp_path):
    source = tmp_path / "source"
    source.write_bytes(b"new")
    os.utime(source, (1_000_000_000, 1_000_000_000))
    (remote / "real").write_bytes(b"old")
    (remote / "real").chmod(0o640)
    (remote / "link").symlink_to("real")
    client.put(source, f"{remote}/link", preserve_mtime=True)
    assert (remote / "link").is_symlink()
    assert (remote / "real").read_bytes() == b"new"
    assert stat.S_IMODE((remote / "real").stat().st_mode) == 0o640
    assert (remote / "real").stat().st_mtime == 1_000_000_000

    target = tmp_path / "target"
    target.write_bytes(b"old")
    target.chmod(0o604)
    client.get(f"{remote}/real", target, preserve_mtime=True)
    assert stat.S_IMODE(target.stat().st_mode) == 0o604
    assert target.stat().st_mtime == 1_000_000_000


def test_get_target_rules(client, remote, tmp_path, monkeypatch):
    (remote / "name").write_bytes(b"x")
    monkeypatch.chdir(tmp_path)
    client.get(f"{remote}/name")
    assert (tmp_path / "name").read_bytes() == b"x"
    with pytest.raises(IsADirectoryError):
        client.get(f"{remote}/name", tmp_path)
    with pytest.raises(sftpx.UnsafePathError):
        client.get(f"{remote}/..")
    with pytest.raises(ValueError, match="does not name a file"):
        client.put(tmp_path / "name", f"{remote}/")
    with pytest.raises(FileNotFoundError):
        client.get(f"{remote}/gone", tmp_path / "gone")
    assert leftovers(tmp_path) == []
    assert not (tmp_path / "gone").exists()


def test_long_names(client, remote, tmp_path):
    name = "n" * 250
    (tmp_path / "s").write_bytes(b"x")
    client.put(tmp_path / "s", f"{remote}/{name}", resume=True)
    client.get(f"{remote}/{name}", tmp_path / name, resume=True)
    assert (tmp_path / name).read_bytes() == b"x"


def test_direct_upload(client, remote, tmp_path):
    (tmp_path / "s").write_bytes(b"x")
    (remote / "t").write_bytes(b"longer than before")
    assert client.put(tmp_path / "s", f"{remote}/t", atomic=False, verify=True).method == "direct"
    assert (remote / "t").read_bytes() == b"x"
    with pytest.raises(ValueError, match="atomic"):
        client.put(tmp_path / "s", f"{remote}/t", atomic=False, resume=True)


def test_old_target_stays_until_the_new_one_is_complete(client, remote, tmp_path):
    (remote / "t").write_bytes(b"old")
    source = tmp_path / "s"
    source.write_bytes(payload(MB))
    during = []

    def watch(done, total):
        during.append((remote / "t").read_bytes() == b"old")
        if done > total // 2:
            raise RuntimeError("stop")

    with pytest.raises(RuntimeError, match="stop"):
        client.put(source, f"{remote}/t", callback=watch)
    assert len(during) > 5
    assert all(during)
    assert (remote / "t").read_bytes() == b"old"
    assert leftovers(remote) == []
    with pytest.raises(RuntimeError, match="stop"):
        client.get(str(source), tmp_path / "t2", callback=watch)
    assert leftovers(tmp_path) == []
    assert client.exists(str(remote))  # the session is still in step


# -- dropped connections -----------------------------------------------------------------


@pytest.mark.parametrize("resume", [False, True])
def test_upload_survives_drops_without_resending_everything(proxied, remote, tmp_path, resume):
    data = payload(40 * MB)
    source = tmp_path / "s"
    source.write_bytes(data)
    client, proxy = proxied([("up", 25 * MB), ("up", 12 * MB)])
    result = client.put(source, f"{remote}/t", resume=resume, verify=True)
    assert (remote / "t").read_bytes() == data
    assert result.reconnects == 2
    assert proxy.bytes["up"] < 75 * MB  # three full uploads would be 120
    assert leftovers(remote) == []


def test_progress_resets_the_attempt_counter(proxied, remote, tmp_path):
    (remote / "s").write_bytes(payload(20 * MB))
    client, _ = proxied([("down", 4 * MB)] * 5)  # more drops than attempts
    assert client.get(f"{remote}/s", tmp_path / "t").reconnects == 5
    assert (tmp_path / "t").read_bytes() == payload(20 * MB)


def test_download_survives_drops_without_refetching(proxied, remote, tmp_path):
    data = payload(20 * MB)
    (remote / "s").write_bytes(data)
    client, proxy = proxied([("down", 12 * MB), ("down", 3 * MB)])
    result = client.get(f"{remote}/s", tmp_path / "t")
    assert (tmp_path / "t").read_bytes() == data
    assert result.reconnects == 2
    assert proxy.bytes["down"] < 26 * MB
    sink = io.BytesIO()
    client, _ = proxied([("down", 12 * MB)])
    client.getfo(f"{remote}/s", sink)
    assert sink.getvalue() == data


def test_file_changed_between_attempts_is_not_mixed(proxied, remote, tmp_path):
    old, new = payload(12 * MB), payload(12 * MB, seed=2)
    (remote / "s").write_bytes(old)
    client, _ = proxied([("down", 6 * MB)])
    changed = []

    def swap(done, total):
        if not changed:
            changed.append(1)
            (tmp_path / "new").write_bytes(new)
            os.utime(tmp_path / "new", (5, 5))
            os.replace(tmp_path / "new", remote / "s")

    client.get(f"{remote}/s", tmp_path / "t", callback=swap)
    assert (tmp_path / "t").read_bytes() == new
    assert leftovers(tmp_path) == []


def test_giving_up_leaves_the_target_alone(proxied, remote, tmp_path):
    (tmp_path / "s").write_bytes(payload(2 * MB))
    (remote / "t").write_bytes(b"old")
    client, _ = proxied([("up", MB)] + [("up", 0)] * 20)
    with pytest.raises((sftpx.ConnectError, sftpx.ConnectionLostError)):
        client.put(tmp_path / "s", f"{remote}/t")
    assert (remote / "t").read_bytes() == b"old"


def test_changes_are_not_repeated_but_the_next_call_reconnects(proxied, remote, monkeypatch):
    client, proxy = proxied([])
    calls = []

    def drop(self, path, mode=0o777):
        calls.append(path)
        raise paramiko.SSHException("Server connection dropped: ")

    with monkeypatch.context() as patch:
        patch.setattr(_wire.WireClient, "mkdir", drop)
        with pytest.raises(sftpx.ConnectionLostError, match="may or may not"):
            client.mkdir(f"{remote}/d")
    assert len(calls) == 1
    client.mkdir(f"{remote}/d")
    assert proxy.connections == 2


@pytest.mark.parametrize("when", ["before", "after"])
def test_drop_during_the_final_rename(client, remote, tmp_path, monkeypatch, when):
    (tmp_path / "s").write_bytes(b"new content")
    (remote / "t").write_bytes(b"old")
    original = _wire.WireClient.posix_rename
    calls = []

    def flaky(self, source, target):
        calls.append(source)
        if when == "after" or len(calls) > 1:
            original(self, source, target)
        if len(calls) == 1:
            raise paramiko.SSHException("Server connection dropped: ")

    monkeypatch.setattr(_wire.WireClient, "posix_rename", flaky)
    result = client.put(tmp_path / "s", f"{remote}/t")
    assert (remote / "t").read_bytes() == b"new content"
    assert result.size == 11
    assert len(calls) == (1 if when == "after" else 2)
    assert leftovers(remote) == []


def test_unresponsive_server_counts_as_lost(options, remote, monkeypatch):
    with sftpx.connect("127.0.0.1", **options, timeout=0.2) as client:
        real, calls = _wire.WireClient.stat, []

        def stall_once(self, path):
            calls.append(path)
            if len(calls) == 1:
                self.channel.recv(1)  # waits for a reply that never comes
            return real(self, path)

        monkeypatch.setattr(_wire.WireClient, "stat", stall_once)
        started = time.monotonic()
        assert client.exists(str(remote))
        assert 0.2 <= time.monotonic() - started < 5
        assert len(calls) == 2


@pytest.mark.parametrize("direction", ["get", "put"])
def test_interrupt_in_the_middle_of_a_reply(client, remote, tmp_path, monkeypatch, direction):
    (remote / "s").write_bytes(payload(MB))
    read_all, calls = _wire.WireClient._read_all, []

    def interrupted(self, count):
        calls.append(count)
        if len(calls) == 40:
            read_all(self, 1)
            raise KeyboardInterrupt
        return read_all(self, count)

    with monkeypatch.context() as patch, pytest.raises(KeyboardInterrupt):
        patch.setattr(_wire.WireClient, "_read_all", interrupted)
        if direction == "get":
            client.get(f"{remote}/s", tmp_path / "t")
        else:
            client.put(remote / "s", f"{remote}/t", verify=True)
    assert not (tmp_path / "t").exists()
    assert leftovers(tmp_path) == []
    client.get(f"{remote}/s", tmp_path / "t")  # reconnects
    assert (tmp_path / "t").read_bytes() == payload(MB)


def test_local_errors_are_not_mistaken_for_a_lost_connection(client, remote):
    (remote / "s").write_bytes(b"x")

    class Broken(io.BytesIO):
        writes = 0

        def write(self, data):
            Broken.writes += 1
            raise BrokenPipeError(errno.EPIPE, "local pipe")

    with pytest.raises(BrokenPipeError):
        client.getfo(f"{remote}/s", Broken())
    assert Broken.writes == 1


# -- reads that stop early ---------------------------------------------------------------


def abort(done, total):
    raise RuntimeError("stop")


def test_upload_after_finding_a_damaged_part(options, remote, tmp_path, slow_sends):
    data = payload(8 * MB)
    source = tmp_path / "s"
    source.write_bytes(data)
    upload_part(remote, source).write_bytes(b"\0" * 100 + data[100:])
    with sftpx.connect("127.0.0.1", **options, timeout=10) as client:
        result = client.put(source, f"{remote}/t", resume=True)
    assert result.reconnects == 0
    assert (remote / "t").read_bytes() == data


@pytest.mark.parametrize("getfo", [False, True])
def test_upload_after_an_aborted_download(options, remote, tmp_path, slow_sends, getfo):
    data = payload(8 * MB)
    (remote / "s").write_bytes(data)
    with sftpx.connect("127.0.0.1", **options, timeout=10) as client:
        with pytest.raises(RuntimeError):
            if getfo:
                client.getfo(f"{remote}/s", io.BytesIO(), callback=abort)
            else:
                client.get(f"{remote}/s", tmp_path / "x", callback=abort)
        result = client.putfo(io.BytesIO(data), f"{remote}/t", atomic=False)
    assert result.reconnects == 0
    assert (remote / "t").read_bytes() == data


@pytest.mark.parametrize("fails", [False, True])
@pytest.mark.parametrize("inner", ["get", "put"])
def test_transfer_inside_a_callback(options, remote, tmp_path, inner, fails):
    data, other = payload(12 * MB), payload(12 * MB, seed=2)
    (remote / "s").write_bytes(data)
    (remote / "s2").write_bytes(other)
    (tmp_path / "u").write_bytes(other)
    calls = []

    def callback(done, total):
        if calls:
            return
        calls.append(done)
        with pytest.raises(RuntimeError) if fails else contextlib.nullcontext():
            if inner == "get":
                client.get(f"{remote}/s2", tmp_path / "t2", callback=abort if fails else None)
            else:
                client.put(tmp_path / "u", f"{remote}/t2", callback=abort if fails else None)

    with sftpx.connect("127.0.0.1", **options, timeout=5) as client:
        result = client.get(f"{remote}/s", tmp_path / "t", callback=callback)
    assert result.reconnects == 0
    assert (tmp_path / "t").read_bytes() == data
    if not fails:
        assert ((tmp_path if inner == "get" else remote) / "t2").read_bytes() == other


def test_paramiko_prefetch_does_not_mix_with_other_packets(client, remote, slow_sends):
    data = payload(4 * MB)
    (remote / "s").write_bytes(data)
    raw = client.paramiko_client
    raw.get_channel().settimeout(10)
    with raw.open(f"{remote}/s", "rb") as source, raw.open(f"{remote}/t", "wb") as target:
        source.prefetch(len(data))  # sends from its own thread
        for start in range(0, MB, 32768):
            target.write(data[start : start + 32768])
        assert source.read() == data
    assert (remote / "t").read_bytes() == data[:MB]


def test_file_closed_by_garbage_collection_while_sending(client, remote, monkeypatch):
    (remote / "s").write_bytes(b"x")
    raw = client.paramiko_client
    forgotten = [raw.open(f"{remote}/s", "rb")]
    original = paramiko.Channel.send

    def send(self, data):
        sent = original(self, data[:10])
        if forgotten:
            forgotten.pop()  # its __del__ sends a CLOSE packet from here
        return sent

    monkeypatch.setattr(paramiko.Channel, "send", send)
    raw.get_channel().settimeout(5)
    result = client.putfo(io.BytesIO(b"content"), f"{remote}/t")
    assert not forgotten
    assert result.reconnects == 0
    assert (remote / "t").read_bytes() == b"content"


def test_short_reads_are_completed(plain, remote, tmp_path):
    def open_(self, path, flags, attr):
        handle = LocalFiles.open(self, path, flags, attr)
        original = handle.read
        handle.read = lambda offset, length: original(offset, min(length, 10_000))
        return handle

    data = payload(300_001)
    (remote / "s").write_bytes(data)
    plain(open=open_).get("/s", tmp_path / "t", verify=True)
    assert (tmp_path / "t").read_bytes() == data


# -- resuming across calls ---------------------------------------------------------------


def upload_part(remote, source):
    info = source.stat()
    return remote / resumable_temp("t", info.st_size, info.st_mtime_ns)


@pytest.mark.parametrize("mode", [True, "full", "sample"])
def test_resume_upload(client, remote, tmp_path, mode):
    data = payload(4 * MB)
    source = tmp_path / "s"
    source.write_bytes(data)

    def stop(done, total):
        if done >= 3 * MB:
            raise RuntimeError("stop")

    with pytest.raises(RuntimeError):
        client.put(source, f"{remote}/t", resume=mode, callback=stop)
    assert leftovers(remote) == [upload_part(remote, source).name]
    result = client.put(source, f"{remote}/t", resume=mode, verify=True)
    assert result.resumed_from > 2 * MB
    assert (remote / "t").read_bytes() == data
    assert leftovers(remote) == []


def test_resume_upload_repairs_a_corrupt_part(client, remote, tmp_path):
    data = payload(MB)
    source = tmp_path / "s"
    source.write_bytes(data)
    damaged = bytearray(data[: MB // 2])
    damaged[300_000] ^= 1
    upload_part(remote, source).write_bytes(damaged)
    result = client.put(source, f"{remote}/t", resume=True)
    assert result.resumed_from == 300_000 // 32768 * 32768
    assert (remote / "t").read_bytes() == data

    upload_part(remote, source).write_bytes(b"Z" * MB)  # right size, wrong content
    assert client.put(source, f"{remote}/t", resume="sample").resumed_from == 0
    assert (remote / "t").read_bytes() == data

    upload_part(remote, source).write_bytes(data + b"surplus")
    assert client.put(source, f"{remote}/t", resume=True).resumed_from == MB
    assert (remote / "t").read_bytes() == data


def test_resume_upload_ignores_a_part_of_another_version(client, remote, tmp_path):
    source = tmp_path / "s"
    source.write_bytes(payload(MB, seed=2))
    os.utime(source, (1, 1))
    upload_part(remote, source).write_bytes(payload(MB, seed=2)[:1000])
    source.write_bytes(payload(MB))
    assert client.put(source, f"{remote}/t", resume="sample").resumed_from == 0
    assert (remote / "t").read_bytes() == payload(MB)


def test_resume_notices_a_change_within_the_same_second(client, remote, tmp_path):
    source = tmp_path / "s"
    old, new = payload(4 * MB), bytearray(payload(4 * MB))
    new[40_000] ^= 1  # between two sampled blocks
    source.write_bytes(old)
    os.utime(source, ns=(0, 1_700_000_000_100_000_000))

    def stop(done, total):
        if done >= 3 * MB:
            raise RuntimeError("stop")

    with pytest.raises(RuntimeError):
        client.put(source, f"{remote}/t", resume="sample", callback=stop)
    source.write_bytes(new)
    os.utime(source, ns=(0, 1_700_000_000_200_000_000))
    client.put(source, f"{remote}/t", resume="sample")
    assert (remote / "t").read_bytes() == new


def test_planted_symlink_is_not_written_through(client, remote, tmp_path):
    source = tmp_path / "s"
    source.write_bytes(b"data")
    victim = tmp_path / "victim"
    victim.write_bytes(b"precious")
    upload_part(remote, source).symlink_to(victim)
    with pytest.raises(sftpx.UnsafePathError):
        client.put(source, f"{remote}/t", resume=True)
    (tmp_path / resumable_temp("back", 4, int(source.stat().st_mtime))).symlink_to(victim)
    with pytest.raises(OSError):
        client.get(str(source), tmp_path / "back", resume=True)
    assert victim.read_bytes() == b"precious"


@pytest.mark.parametrize("mode", ["full", "sample"])
def test_resume_download(client, remote, tmp_path, mode):
    data = payload(4 * MB)
    (remote / "s").write_bytes(data)
    part = tmp_path / resumable_temp("t", len(data), int((remote / "s").stat().st_mtime))
    part.write_bytes(data[: 3 * MB])
    result = client.get(f"{remote}/s", tmp_path / "t", resume=mode)
    assert result.resumed_from == 3 * MB
    assert (tmp_path / "t").read_bytes() == data

    damaged = bytearray(data[: 3 * MB])
    damaged[MB + 5] ^= 1
    damaged[0] ^= mode == "sample"
    part.write_bytes(damaged)
    result = client.get(f"{remote}/s", tmp_path / "t", resume=mode)
    assert result.resumed_from == (MB if mode == "full" else 0)
    assert (tmp_path / "t").read_bytes() == data
    assert leftovers(tmp_path) == []


def test_sampled_resume_saves_traffic(proxied, remote, tmp_path):
    data = payload(20 * MB)
    (remote / "s").write_bytes(data)
    part = tmp_path / resumable_temp("t", len(data), int((remote / "s").stat().st_mtime))
    part.write_bytes(data[: 18 * MB])
    client, proxy = proxied([])
    client.get(f"{remote}/s", tmp_path / "t", resume="sample")
    assert (tmp_path / "t").read_bytes() == data
    assert proxy.bytes["down"] < 4 * MB


def test_failed_download_keeps_its_part_only_with_resume(client, remote, tmp_path):
    (remote / "s").write_bytes(payload(MB))

    def stop(done, total):
        if done > total // 2:
            raise RuntimeError("stop")

    for resume in (False, True):
        with pytest.raises(RuntimeError):
            client.get(f"{remote}/s", tmp_path / "t", resume=resume, callback=stop)
        assert len(leftovers(tmp_path)) == resume
    assert client.get(f"{remote}/s", tmp_path / "t", resume=True).resumed_from > MB // 2 - 65536
    assert (tmp_path / "t").read_bytes() == payload(MB)


# -- servers without the OpenSSH extensions, and faulty ones -----------------------------


@pytest.fixture
def plain(python_server, remote):
    """Connect to a server without posix-rename and fsync, with optional overrides."""
    opened = []

    def make(**overrides):
        files = type("Files", (LocalFiles,), {"root": remote, **overrides})
        client = sftpx.connect("127.0.0.1", **python_server(files)[1])
        opened.append(client)
        return client

    yield make
    for client in opened:
        client.close()


def test_fallback_rename(plain, remote, tmp_path):
    client = plain()
    source = tmp_path / "s"
    source.write_bytes(payload(100_000))
    assert client.put(source, "/t").method == "rename"
    source.write_bytes(payload(100_001))
    assert client.put(source, "/t", verify=True).method == "backup-rename"
    assert (remote / "t").read_bytes() == payload(100_001)
    assert leftovers(remote) == []


@pytest.mark.parametrize("operation", ["put", "putfo", "rename"])
def test_failed_restore_names_both_files(plain, remote, tmp_path, operation):
    def rename(self, oldpath, newpath):
        if newpath == "/t":
            return paramiko.SFTP_PERMISSION_DENIED
        return LocalFiles.rename(self, oldpath, newpath)

    client = plain(rename=rename)
    (remote / "t").write_bytes(b"old")
    (remote / "n").write_bytes(b"new")
    (tmp_path / "s").write_bytes(b"new")
    with pytest.raises(sftpx.TransferError) as info:
        if operation == "put":
            client.put(tmp_path / "s", "/t")
        elif operation == "putfo":
            client.putfo(io.BytesIO(b"new"), "/t")
        else:
            client.rename("/n", "/t", overwrite=True)
    files = {path.read_bytes(): path.name for path in remote.iterdir()}
    assert set(files) == {b"old", b"new"}
    assert files[b"old"] in str(info.value)
    assert files[b"new"] in str(info.value)


def test_connection_lost_during_replacement_names_the_backup(plain, remote, tmp_path, monkeypatch):
    client = plain()
    client._retry = sftpx.RetryPolicy(attempts=1)
    (remote / "t").write_bytes(b"old")
    original = _wire.WireClient.rename

    def rename(self, oldpath, newpath):
        if newpath == "/t" and not (remote / "t").exists():
            self.channel.get_transport().close()
        return original(self, oldpath, newpath)

    monkeypatch.setattr(_wire.WireClient, "rename", rename)
    with pytest.raises(sftpx.ConnectionLostError) as info:
        client.putfo(io.BytesIO(b"new"), "/t")
    files = {path.read_bytes(): path.name for path in remote.iterdir()}
    assert files[b"old"] in str(info.value)
    assert files[b"new"] in str(info.value)


def test_fallback_restores_the_old_file_if_the_rename_fails(plain, remote, tmp_path):
    def rename(self, oldpath, newpath):
        if newpath == "/t" and "backed" not in str(self.__dict__):
            backups = [n for n in os.listdir(remote) if n.startswith(".t.")]
            if len(backups) == 2:  # the old file has been moved aside
                self.backed = True
                return paramiko.SFTP_FAILURE
        return LocalFiles.rename(self, oldpath, newpath)

    client = plain(rename=rename)
    (remote / "t").write_bytes(b"old")
    (tmp_path / "s").write_bytes(b"new")
    with pytest.raises(OSError, match="Failure"):
        client.put(tmp_path / "s", "/t")
    assert (remote / "t").read_bytes() == b"old"
    assert leftovers(remote) == []


def test_fsync_is_used_where_available(client, plain, remote, tmp_path, monkeypatch):
    original, answers = _wire.WireClient.fsync, []

    def spy(self, handle):
        answers.append(original(self, handle))
        return answers[-1]

    monkeypatch.setattr(_wire.WireClient, "fsync", spy)
    (tmp_path / "s").write_bytes(b"x")
    client.put(tmp_path / "s", f"{remote}/a")
    plain().put(tmp_path / "s", "/b")
    assert answers == [True, False]


def test_verify_detects_corruption_before_replacing(plain, remote, tmp_path):
    def open_corrupting(self, path, flags, attr):
        handle = LocalFiles.open(self, path, flags, attr)
        if flags & (os.O_WRONLY | os.O_RDWR):
            original = handle.write
            handle.write = lambda offset, data: original(offset, b"!" + data[1:])
        return handle

    client = plain(open=open_corrupting)
    (remote / "t").write_bytes(b"old")
    (tmp_path / "s").write_bytes(b"new content")
    with pytest.raises(sftpx.ChecksumMismatchError):
        client.put(tmp_path / "s", "/t", verify=True, resume=True)
    assert (remote / "t").read_bytes() == b"old"
    assert leftovers(remote) == []


def test_late_write_error_is_reported(plain, remote, tmp_path):
    """Paramiko's own put() does not look at the replies of its last writes."""

    def open_full_disk(self, path, flags, attr):
        handle = LocalFiles.open(self, path, flags, attr)
        if flags & (os.O_WRONLY | os.O_RDWR):
            original = handle.write
            handle.write = lambda offset, data: (
                paramiko.SFTP_FAILURE if offset == 65536 else original(offset, data)
            )
        return handle

    client = plain(open=open_full_disk)
    (tmp_path / "s").write_bytes(payload(200_000))
    with pytest.raises(OSError, match="Failure"):
        client.put(tmp_path / "s", "/t", confirm=False)
    assert os.listdir(remote) == []


def test_short_upload_is_detected(plain, remote, tmp_path):
    def shrunk(self, path):
        attrs = LocalFiles.stat(self, path)
        if isinstance(attrs, paramiko.SFTPAttributes):
            attrs.st_size -= 1
        return attrs

    client = plain(stat=shrunk)
    (tmp_path / "s").write_bytes(b"abc")
    with pytest.raises(sftpx.TransferError, match="expected 3 bytes but found 2"):
        client.put(tmp_path / "s", "/t")
    assert os.listdir(remote) == []


def test_short_download_is_detected(plain, remote, tmp_path):
    def exaggerating(self, path, flags, attr):
        handle = LocalFiles.open(self, path, flags, attr)
        original = handle.stat

        def stat_():
            attrs = original()
            attrs.st_size += 10
            return attrs

        handle.stat = stat_
        return handle

    client = plain(open=exaggerating)
    (remote / "s").write_bytes(payload(100_000))
    with pytest.raises(sftpx.TransferError, match="expected 100010"):
        client.get("/s", tmp_path / "t")
    assert not (tmp_path / "t").exists()
    assert leftovers(tmp_path) == []
