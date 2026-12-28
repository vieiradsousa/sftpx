from __future__ import annotations

import os
import stat
from pathlib import Path

import paramiko
import pytest

import sftpx
from support import LocalFiles


def make_tree(base: Path) -> None:
    (base / "sub/deeper").mkdir(parents=True)
    (base / "empty").mkdir()
    (base / "top.txt").write_text("top")
    (base / "sub/deeper/x y \u00e9.txt").write_text("deep")
    (base / "link").symlink_to("top.txt")
    (base / "dirlink").symlink_to("sub")
    (base / "loop").symlink_to(".")
    (base / "dangling").symlink_to("nowhere")
    os.mkfifo(base / "fifo")


def files_below(base: Path) -> dict[str, str]:
    return {str(p.relative_to(base)): p.read_text() for p in sorted(base.rglob("*")) if p.is_file()}


PLAIN = {"sub/deeper/x y \u00e9.txt": "deep", "top.txt": "top"}
FOLLOWED = {**PLAIN, "link": "top", "dirlink/deeper/x y \u00e9.txt": "deep"}


@pytest.mark.parametrize("direction", ["get", "put"])
@pytest.mark.parametrize("follow", [False, True])
def test_recursive(client, remote, tmp_path, direction, follow):
    make_tree(remote)
    target = tmp_path / "target"
    transfer = client.get_recursive if direction == "get" else client.put_recursive
    result = transfer(str(remote), str(target), follow_symlinks=follow)
    assert files_below(target) == (FOLLOWED if follow else PLAIN)
    assert (target / "empty").is_dir()
    assert not any(p.is_symlink() for p in target.rglob("*"))
    assert len(result.files) == (4 if follow else 2)
    reasons = {os.path.basename(path): reason for path, reason in result.skipped}
    assert reasons["fifo"] == "not a regular file"
    if follow:
        assert reasons["dangling"] == "dangling symlink"
        assert reasons["loop"] == "symlink loop"
    else:
        assert {reasons[n] for n in ("link", "dirlink", "loop", "dangling")} == {"symlink"}
    transfer(str(remote), str(target), follow_symlinks=follow)  # again, over existing files


# -- hostile servers ---------------------------------------------------------------------


@pytest.fixture
def evil(python_server, tmp_path):
    """Connect to a server whose directory listings come from a function."""
    opened = []

    def make(listing):
        class Evil(LocalFiles):
            root = tmp_path / "served"

            def list_folder(self, path):
                result = []
                for name, mode in listing(path):
                    attrs = paramiko.SFTPAttributes()
                    attrs.filename, attrs.st_mode, attrs.st_size = name, mode, 5
                    result.append(attrs)
                return result

            def stat(self, path):
                attrs = paramiko.SFTPAttributes()
                attrs.st_mode, attrs.st_size = stat.S_IFREG | 0o644, 5
                return attrs

            def open(self, path, flags, attr):
                (tmp_path / "payload").write_bytes(b"pwned")
                return super().open("/payload", flags, attr)

            def _path(self, path):
                return str(tmp_path) + path

        client = sftpx.connect("127.0.0.1", **python_server(Evil)[1])
        opened.append(client)
        return client

    yield make
    for client in opened:
        client.close()


def snapshot(base: Path) -> set[str]:
    return {str(p) for p in base.rglob("*") if p.name != "payload"}


FILE, DIR = stat.S_IFREG | 0o644, stat.S_IFDIR | 0o755


@pytest.mark.parametrize("mode", [FILE, DIR])
@pytest.mark.parametrize(
    "name", ["../escaped", "a/../../escaped", "/tmp/sftpx-escaped", "sub/file", "", "nul\0byte"]
)
def test_malicious_names_abort(evil, tmp_path, name, mode):
    client = evil(lambda path: [(name, mode)] if path == "/" else [])
    target = tmp_path / "target"
    target.mkdir()
    before = snapshot(tmp_path)
    with pytest.raises(sftpx.UnsafePathError, match="not a plain name"):
        client.get_recursive("/", target)
    with pytest.raises(sftpx.UnsafePathError):
        client.listdir("/")
    with pytest.raises(sftpx.UnsafePathError):
        list(client.walk("/"))
    assert snapshot(tmp_path) == before
    assert not Path("/tmp/sftpx-escaped").exists()


def test_dot_entries_are_ignored(evil, tmp_path):
    client = evil(lambda path: [(".", DIR), ("..", DIR), ("ok", FILE)])
    client.get_recursive("/", tmp_path / "target")
    assert os.listdir(tmp_path / "target") == ["ok"]


def test_same_name_as_symlink_then_directory(evil, tmp_path):
    """The classic trick: announce a symlink, then a directory of the same name."""
    outside = tmp_path / "outside"
    outside.mkdir()
    listing = [("x", stat.S_IFLNK | 0o777), ("x", DIR)]
    client = evil(lambda path: listing if path == "/" else [("f", FILE)])
    client.get_recursive("/", tmp_path / "target")
    assert not (tmp_path / "target/x").is_symlink()
    assert os.listdir(outside) == []


def test_existing_local_symlinks_are_not_followed(evil, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "file").write_text("precious")
    target = tmp_path / "target"
    target.mkdir()
    (target / "dir").symlink_to(outside)
    client = evil(lambda path: [("dir", DIR)] if path == "/" else [("file", FILE)])
    with pytest.raises(sftpx.UnsafePathError, match="refusing to write through"):
        client.get_recursive("/", target)
    (target / "dir").unlink()
    (target / "file").symlink_to(outside / "file")
    client = evil(lambda path: [("file", FILE)])
    client.get_recursive("/", target)
    assert not (target / "file").is_symlink()
    assert (target / "file").read_bytes() == b"pwned"
    assert (outside / "file").read_text() == "precious"


def test_endless_nesting_stops(evil, tmp_path):
    client = evil(lambda path: [("d", DIR)])
    with pytest.raises(sftpx.TransferError, match="levels deep"):
        client.get_recursive("/", tmp_path / "t")
    with pytest.raises(sftpx.TransferError, match="levels deep"):
        list(client.walk("/"))
