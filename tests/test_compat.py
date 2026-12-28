from __future__ import annotations

import contextlib
import inspect
import io
import logging
import os
import shutil
import subprocess
from pathlib import Path

import paramiko
import pytest

import sftpx
import sftpx.compat as pysftp
from support import USER, LocalFiles, public
from test_transfer import MB, payload
from test_trees import DIR, FILE, evil, files_below, make_tree  # noqa: F401

# Names, order and defaults of parameters, taken from the pysftp 0.2.9 source distribution.
CONNECTION = {
    "__init__": "host, username=None, private_key=None, password=None, port=22, "
    "private_key_pass=None, ciphers=None, log=False, cnopts=None, default_path=None",
    "get": "remotepath, localpath=None, callback=None, preserve_mtime=False",
    "get_d": "remotedir, localdir, preserve_mtime=False",
    "get_r": "remotedir, localdir, preserve_mtime=False",
    "getfo": "remotepath, flo, callback=None",
    "put": "localpath, remotepath=None, callback=None, confirm=True, preserve_mtime=False",
    "put_d": "localpath, remotepath, confirm=True, preserve_mtime=False",
    "put_r": "localpath, remotepath, confirm=True, preserve_mtime=False",
    "putfo": "flo, remotepath=None, file_size=0, callback=None, confirm=True",
    "execute": "command",
    "cd": "remotepath=None",
    "chdir": "remotepath",
    "cwd": "remotepath",
    "chmod": "remotepath, mode=777",
    "chown": "remotepath, uid=None, gid=None",
    "getcwd": "",
    "listdir": "remotepath='.'",
    "listdir_attr": "remotepath='.'",
    "mkdir": "remotepath, mode=777",
    "normalize": "remotepath",
    "isdir": "remotepath",
    "isfile": "remotepath",
    "makedirs": "remotedir, mode=777",
    "readlink": "remotelink",
    "remove": "remotefile",
    "unlink": "remotefile",
    "rmdir": "remotepath",
    "rename": "remote_src, remote_dest",
    "stat": "remotepath",
    "lstat": "remotepath",
    "close": "",
    "open": "remote_file, mode='r', bufsize=-1",
    "exists": "remotepath",
    "lexists": "remotepath",
    "symlink": "remote_src, remote_dest",
    "truncate": "remotepath, size",
    "walktree": "remotepath, fcallback, dcallback, ucallback, recurse=True",
}
PROPERTIES = [
    "pwd",
    "sftp_client",
    "active_ciphers",
    "active_compression",
    "security_options",
    "logfile",
    "timeout",
    "remote_server_key",
]
FUNCTIONS = {
    "known_hosts": "",
    "st_mode_to_int": "val",
    "path_advance": f"thepath, sep={os.sep!r}",
    "path_retreat": f"thepath, sep={os.sep!r}",
    "reparent": "newparent, oldpath",
    "walktree": "localpath, fcallback, dcallback, ucallback, recurse=True",
    "cd": "localpath=None",
}


def parameters(function) -> str:
    plain = [
        str(p.replace(annotation=inspect.Parameter.empty))
        for p in inspect.signature(function).parameters.values()
        if p.name != "self"
    ]
    return ", ".join(plain)


def test_signatures_match_pysftp():
    assert {n: parameters(getattr(pysftp.Connection, n)) for n in CONNECTION} == CONNECTION
    assert {n: parameters(getattr(pysftp, n)) for n in FUNCTIONS} == FUNCTIONS
    assert all(isinstance(getattr(pysftp.Connection, n), property) for n in PROPERTIES)
    assert parameters(pysftp.CnOpts) == "knownhosts=None"


@pytest.fixture
def cnopts(known_hosts):
    return pysftp.CnOpts(knownhosts=str(known_hosts))


@pytest.fixture
def settings(sshd, keys, cnopts):
    return {
        "host": "127.0.0.1",
        "username": USER,
        "private_key": str(keys.ed25519),
        "port": sshd.port,
        "cnopts": cnopts,
    }


@pytest.fixture
def sftp(settings, remote):
    with pysftp.Connection(**settings, default_path=str(remote)) as connection:
        yield connection


def test_working_directory(sftp, remote):
    real = os.path.realpath(remote)
    assert sftp.pwd == real
    sftp.mkdir("sub", mode=750)
    assert pysftp.st_mode_to_int(sftp.stat("sub").st_mode) == 750
    with sftp.cd("sub"):
        assert sftp.pwd == f"{real}/sub"
        assert sftp.getcwd() == f"{real}/sub"
    assert sftp.pwd == real
    sftp.makedirs("x/y/z")
    sftp.cwd("x")
    assert sftp.listdir() == ["y"]


def test_files(sftp, remote, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Path("local.txt").write_text("hello")
    os.utime("local.txt", (1_000_000_000, 1_000_000_000))
    attrs = sftp.put("local.txt", preserve_mtime=True)
    assert (attrs.st_size, attrs.st_mtime) == (5, 1_000_000_000)
    assert sftp.put("local.txt", "direct.txt", confirm=False).st_size is None
    seen = []
    assert sftp.putfo(io.BytesIO(b"abc"), "fo", 3, lambda *a: seen.append(a)).st_size == 3
    assert seen == [(3, 3)]
    with pytest.raises(TypeError):
        sftp.putfo(io.BytesIO(b"abc"))
    assert sftp.listdir() == ["direct.txt", "fo", "local.txt"]
    assert [a.filename for a in sftp.listdir_attr()] == sftp.listdir()

    Path("local.txt").unlink()
    assert sftp.get("local.txt", preserve_mtime=True) is None
    assert Path("local.txt").stat().st_mtime == 1_000_000_000
    sink = io.BytesIO()
    assert sftp.getfo("fo", sink) == 3
    assert sink.getvalue() == b"abc"

    sftp.chmod("fo", 600)
    assert (remote / "fo").stat().st_mode & 0o777 == 0o600
    sftp.chown("fo", uid=os.getuid())
    sftp.symlink("fo", "ln")
    assert sftp.readlink("ln") == os.path.realpath(remote / "fo")
    assert sftp.truncate("fo", 1) == 1
    sftp.rename("fo", "gone")
    assert sftp.lexists("ln")
    assert not sftp.exists("ln")
    assert sftp.isfile("gone")
    assert not sftp.isdir("gone")
    assert not sftp.isdir("missing")
    assert sftp.isdir(".")
    sftp.unlink("gone")
    with sftp.open("local.txt") as handle:
        assert handle.read() == b"hello"


def test_trees(sftp, remote, tmp_path):
    make_tree(remote / "tree")
    (remote / "tree/loop").unlink()
    (remote / "tree/dangling").unlink()
    expected = {
        "tree/top.txt": "top",
        "tree/link": "top",
        "tree/sub/deeper/x y \u00e9.txt": "deep",
        "tree/dirlink/deeper/x y \u00e9.txt": "deep",
    }
    sftp.get_r("tree", str(tmp_path / "got"))
    assert files_below(tmp_path / "got") == expected
    # An absolute remote path is repeated below the local directory, as in pysftp.
    sftp.get_r(f"{remote}/tree/sub", str(tmp_path / "abs"))
    assert (tmp_path / "abs" / str(remote).lstrip("/") / "tree/sub/deeper").is_dir()
    (tmp_path / "flat").mkdir()
    sftp.get_d("tree", str(tmp_path / "flat"))
    assert files_below(tmp_path / "flat") == {"top.txt": "top"}

    sftp.mkdir("up")
    sftp.put_r(str(tmp_path / "got"), "up")
    assert files_below(remote / "up") == expected
    sftp.mkdir("up_d")
    sftp.put_d(str(tmp_path / "got/tree"), "up_d")
    assert sorted(files_below(remote / "up_d")) == ["link", "top.txt"]
    with pytest.raises(FileNotFoundError):
        sftp.put_r(str(tmp_path / "got"), "missing")

    seen = pysftp.WTCallbacks()
    sftp.walktree("tree", seen.file_cb, seen.dir_cb, seen.unk_cb)
    assert seen.flist == sorted(expected)
    assert "tree/sub/deeper" in seen.dlist
    assert seen.ulist == ["tree/fifo"]


def test_hostile_names(evil, tmp_path):  # noqa: F811
    params = evil(lambda path: [("../escaped", FILE), ("ok", DIR)])._params
    options = pysftp.CnOpts(knownhosts=str(tmp_path / f"known_hosts_{params.port}"))
    with (
        pysftp.Connection(
            "127.0.0.1", "tester", password=params.password, port=params.port, cnopts=options
        ) as connection,
        pytest.raises(sftpx.UnsafePathError),
    ):
        connection.get_r(".", str(tmp_path / "target"))
    assert not (tmp_path / "escaped").exists()


def test_information_and_execute(sftp):
    assert all(isinstance(c, str) for c in sftp.active_ciphers)
    assert sftp.active_compression == ("none", "none")
    assert sftp.security_options.ciphers
    assert sftp.remote_server_key.get_name() == "ssh-ed25519"
    assert isinstance(sftp.sftp_client, paramiko.SFTPClient)
    assert sftp.timeout is None
    sftp.timeout = 5
    assert sftp.timeout == 5
    assert sftp.logfile is False
    assert sftp.execute("echo out; echo err >&2") == [b"out\n"]
    assert sftp.execute("echo err >&2") == [b"err\n"]


def test_options(settings, cnopts, tmp_path):
    cnopts.compression = True
    cnopts.ciphers = ("aes256-ctr",)
    cnopts.log = str(tmp_path / "log")
    handlers = list(logging.getLogger("paramiko").handlers)
    connection = pysftp.Connection(**settings)
    assert connection.active_ciphers == ("aes256-ctr", "aes256-ctr")
    assert connection.active_compression[0].startswith("zlib")
    connection.close()
    connection.close()
    assert "aes256-ctr" in (tmp_path / "log").read_text()
    assert logging.getLogger("paramiko").handlers == handlers
    with pytest.raises(pysftp.SSHException, match="closed"):
        connection.listdir()
    with pytest.warns(DeprecationWarning, match="log parameter"):
        connection = pysftp.Connection(**settings, log=True)
    connection.close()
    os.unlink(connection.logfile)


# -- host keys and credentials -----------------------------------------------------------


def test_hostkeys_none_is_refused_and_the_loud_option_works(settings, cnopts, known_hosts):
    with pytest.raises(pysftp.HostKeysException, match="insecure_disable_host_key_verification"):
        cnopts.hostkeys = None
    cnopts.hostkeys.clear()
    with pytest.raises(pysftp.HostKeyVerificationException, match="SHA256:") as info:
        pysftp.Connection(**settings)
    assert isinstance(info.value, pysftp.SSHException)
    cnopts.insecure_disable_host_key_verification = True
    with pytest.warns(sftpx.InsecureHostKeyWarning):
        pysftp.Connection(**settings).close()


def test_changed_revoked_and_added_keys(settings, sshd, keys, known_hosts):
    good = sshd.known_hosts_line()
    known_hosts.write_text(sshd.known_hosts_line(keys.stranger))
    settings["cnopts"] = pysftp.CnOpts(str(known_hosts))
    with pytest.raises(pysftp.HostKeyVerificationException, match="does NOT match"):
        pysftp.Connection(**settings)
    known_hosts.write_text(f"{good}@revoked * {public(keys.host_ed25519)}\nbad ssh-rsa !!\n")
    settings["cnopts"] = pysftp.CnOpts(str(known_hosts))
    with pytest.raises(pysftp.HostKeyVerificationException, match="REVOKED"):
        pysftp.Connection(**settings)

    # The way pysftp users add a key by hand: bare host name, any port.
    known_hosts.write_text(f"other.example {public(keys.rsa)}\n")
    settings["cnopts"] = options = pysftp.CnOpts(str(known_hosts))
    with pytest.raises(pysftp.SSHException, match="No hostkey"):
        options.get_hostkey("127.0.0.1")
    key = paramiko.Ed25519Key.from_private_key_file(str(keys.host_ed25519))
    options.hostkeys.add("127.0.0.1", "ssh-ed25519", key)
    assert options.get_hostkey("127.0.0.1") == key
    pysftp.Connection(**settings).close()


def test_hashed_known_hosts(settings, known_hosts):
    subprocess.run(["ssh-keygen", "-H", "-f", str(known_hosts)], check=True, capture_output=True)
    settings["cnopts"] = pysftp.CnOpts(str(known_hosts))
    pysftp.Connection(**settings).close()


def test_cnopts_without_usable_file(tmp_path):
    with pytest.warns(UserWarning, match="Failed to load HostKeys"):
        pysftp.CnOpts()
    (tmp_path / "empty").touch()
    with pytest.raises(pysftp.HostKeysException):
        pysftp.CnOpts(str(tmp_path / "empty"))


def test_credentials(settings, keys, isolated_home, python_server, tmp_path):
    settings["private_key"] = None
    with pytest.raises(pysftp.CredentialException):
        pysftp.Connection(**settings)
    shutil.copy(keys.ed25519, isolated_home / ".ssh/id_ed25519")
    pysftp.Connection(**settings).close()
    settings["private_key"] = paramiko.RSAKey.from_private_key_file(str(keys.rsa))
    pysftp.Connection(**settings).close()
    settings["private_key"] = str(keys.stranger)
    with pytest.raises(pysftp.AuthenticationException):
        pysftp.Connection(**settings)
    settings["private_key"] = str(keys.encrypted)
    with pytest.raises(paramiko.PasswordRequiredException):
        pysftp.Connection(**settings)
    pysftp.Connection(**settings, private_key_pass="correct horse").close()

    server, options = python_server(type("Files", (LocalFiles,), {"root": tmp_path}))
    with pysftp.Connection(
        "127.0.0.1",
        "tester",
        password=server.password,
        port=server.port,
        cnopts=pysftp.CnOpts(str(options["known_hosts"])),
    ) as connection:
        assert connection.exists("/")


def test_unreachable(settings):
    settings["port"] = 1
    with pytest.raises(pysftp.ConnectionException, match="Could not connect") as info:
        pysftp.Connection(**settings)
    assert info.value.args == ("127.0.0.1", 1)


def test_lost_connection_is_not_reported_as_a_missing_file(sftp, remote):
    assert sftp.exists(str(remote))
    sftp._transport.close()
    with pytest.raises((sftpx.ConnectionLostError, pysftp.SSHException)):
        sftp.exists(str(remote))
    with pytest.raises(sftpx.ConnectionLostError):
        sftp.get(str(remote))


def test_helpers(tmp_path):
    assert list(pysftp.path_advance("/a/b/c")) == ["/a", "/a/b", "/a/b/c"]
    assert list(pysftp.path_retreat("a/b/c")) == ["a/b/c", "a/b", "a"]
    assert pysftp.reparent("new", "/old/x") == "new/./old/x"
    assert pysftp.reparent("new", "old") == "new/old"
    make_tree(tmp_path / "tree")
    for name in ("loop", "dangling"):
        (tmp_path / "tree" / name).unlink()
    seen = pysftp.WTCallbacks()
    with pysftp.cd(str(tmp_path)):
        pysftp.walktree("tree", seen.file_cb, seen.dir_cb, seen.unk_cb, recurse=False)
    assert seen.flist == ["tree/link", "tree/top.txt"]
    assert Path.cwd() != tmp_path


def test_put_after_an_aborted_get(settings, remote, tmp_path, slow_sends):
    data = payload(8 * MB)
    (remote / "s").write_bytes(data)
    (tmp_path / "u").write_bytes(data)

    def abort(done, total):
        raise RuntimeError("stop")

    with pysftp.Connection(**settings) as sftp:
        sftp.timeout = 10
        with pytest.raises(RuntimeError):
            sftp.get(f"{remote}/s", str(tmp_path / "x"), callback=abort)
        sftp.put(str(tmp_path / "u"), f"{remote}/t")
    assert (remote / "t").read_bytes() == data


@pytest.mark.parametrize("fails", [False, True])
@pytest.mark.parametrize("inner", ["get", "put"])
def test_transfer_inside_a_callback(settings, remote, tmp_path, inner, fails):
    data = payload(12 * MB)
    (remote / "s").write_bytes(data)
    (tmp_path / "u").write_bytes(data)
    calls = []

    def abort(done, total):
        raise RuntimeError("stop")

    def callback(done, total):
        if calls:
            return
        calls.append(done)
        with pytest.raises(RuntimeError) if fails else contextlib.nullcontext():
            if inner == "get":
                sftp.get(f"{remote}/s", str(tmp_path / "t2"), callback=abort if fails else None)
            else:
                sftp.put(str(tmp_path / "u"), f"{remote}/t2", callback=abort if fails else None)

    with pysftp.Connection(**settings) as sftp:
        sftp.timeout = 5
        sftp.get(f"{remote}/s", str(tmp_path / "t"), callback=callback)
    assert (tmp_path / "t").read_bytes() == data
    if not fails:
        assert ((tmp_path if inner == "get" else remote) / "t2").read_bytes() == data
