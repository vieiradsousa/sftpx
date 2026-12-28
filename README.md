# sftpx

A typed SFTP client for Python 3.10+ that is safe by default. It verifies host keys, uploads
atomically, and checks partial files before resuming them. It also has a module shaped like
[pysftp](https://pypi.org/project/pysftp/) and a codemod for moving old programs over.

Version 0.1.0 is not published on PyPI.

## Why

pysftp's last release, 0.2.9, is from 2016. It runs `from paramiko import DSSKey` on import, and
paramiko 4.0 removed that name, so pysftp cannot be imported with paramiko 4 or 5. If the import
error is your only problem, a drop-in fork such as pysftp-ng or sftpkit may be enough.

sftpx is about the transfers themselves:

- An interrupted upload never leaves a half-written file under the final name.
- A changed host key is an error with the fingerprint and the fix in the message.
- A dropped connection continues where it stopped, within the same call.
- A malicious server cannot make a recursive download write outside the target directory.

## Install

From a checkout of this directory:

```sh
pip install .            # sync client, needs paramiko 3.4 to 5.x
pip install '.[async]'   # adds the asyncssh-based client
```

## Quick start

This needs an SFTP server whose key is in your `known_hosts`. Set `SFTP_HOST`, `SFTP_PORT`,
`SFTP_USER`, `SFTP_KEY` and `SFTP_KNOWN_HOSTS`, or replace the values.

```python
import os
import sftpx

with open("report.csv", "w") as f:
    f.write("id,amount\n1,10\n")

with sftpx.connect(
    os.environ["SFTP_HOST"],
    port=int(os.environ["SFTP_PORT"]),
    username=os.environ["SFTP_USER"],
    key_file=os.environ["SFTP_KEY"],
    known_hosts=os.environ["SFTP_KNOWN_HOSTS"],  # default: ~/.ssh/known_hosts
) as sftp:
    sftp.makedirs("sftpx-demo/2026")
    result = sftp.put("report.csv", "sftpx-demo/2026/report.csv", verify=True)
    print(result.size, result.method, result.sha256)
    print(sftp.listdir("sftpx-demo/2026"))
    sftp.get("sftpx-demo/2026/report.csv", "copy.csv")
    tree = sftp.get_recursive("sftpx-demo", "download")
    print(tree.files, tree.skipped)
```

Credentials are `password=`, `key_file=` (with `passphrase=` if encrypted; Ed25519, ECDSA or RSA)
or `pkey=` for a loaded paramiko key. With none of them, ssh-agent is used. If a key and a password
are given, the key goes first and the password serves as fallback or second factor.

Other methods: `getfo`, `putfo`, `scandir`, `walk`, `stat`, `lstat`, `exists`, `mkdir`, `rename`,
`remove`, `rmdir`, `chmod`, `realpath`, `put_recursive`. `sftp.paramiko_client` gives access to the
underlying client.

## Host keys

The key is checked before any credential is sent. By default `~/.ssh/known_hosts` and
`/etc/ssh/ssh_known_hosts` are read. Hashed names, `[host]:port`, wildcards, negation and
`@revoked` work.

| Situation | Exception |
|---|---|
| host not listed | `UnknownHostKeyError` |
| host listed with another key, or only with another key type | `HostKeyMismatchError` |
| key marked `@revoked` | `RevokedHostKeyError` |

Each message shows the fingerprint. For an unknown or changed key it also shows the exact line to
add once you have confirmed the fingerprint. sftpx never writes to `known_hosts`. On a port other
than 22 only a `[host]:port` entry counts; OpenSSH also accepts a matching entry without the port.

The only way to switch this off is `insecure_disable_host_key_verification=True`, which emits an
`InsecureHostKeyWarning`. Anyone on the network path can then read your password and data.

## Transfers

**Uploads** go to a hidden temporary name in the target's directory, are flushed with
`fsync@openssh.com` if the server has it, have their size checked, and are then moved into place
with `posix-rename@openssh.com`. An existing target keeps its permission bits. If the target is a
symlink, the file it points to is replaced. `result.method` says which route was taken:

| `method` | Meaning |
|---|---|
| `posix-rename` | atomic replacement |
| `rename` | the server lacks the extension; plain rename worked |
| `backup-rename` | the server lacks the extension and refuses to overwrite: the old file is moved aside, the new one moved in, the old one deleted. **Not atomic**: for a moment the target name does not exist. If the second step fails, the old file is moved back; if that fails too, or the connection is lost for good, both files are kept and the error names them |
| `direct` | you passed `atomic=False` |

**Downloads** use a temporary local file and `os.replace` in the same way.

**Verification.** Standard SFTP has no portable checksum request. `verify=True` therefore reads the
whole remote file back and compares SHA-256, before the rename for uploads. That roughly doubles
the traffic and the time.

**Retries.** Refused, reset or timed-out connections are retried with exponential backoff
(`retry=RetryPolicy(attempts=3, base_delay=0.5, max_delay=15.0)`); the count restarts whenever a
transfer makes progress. Rejected credentials, host-key problems and errors reported by the server
are never retried. `put` and `get` continue from the last byte known to be good. `mkdir`,
`rename`, `remove`, `rmdir`, `chmod`, `put(atomic=False)` and `putfo` from an unseekable object are
not repeated: they raise `ConnectionLostError`, because the first try may have taken effect.

**Resuming a previous call.** With `resume=`, a failed transfer keeps its partial file
(`.NAME.SIZE-MTIME.sftpx-part`), and the next call with the same source continues it. The source's
size and modification time are part of the name, so a source with a new size or time starts over.
The time is compared in nanoseconds for a local source, but only in whole seconds for a remote one.

| `resume=` | Check of the existing part | Cost |
|---|---|---|
| `True` or `"full"` | every byte; a damaged part is kept up to the damage | reads the part from the server. For a **download** that is as much traffic as starting again |
| `"sample"` | 16 blocks of 32 KiB, including the first and last | about 0.5 MB; damage elsewhere goes unnoticed. Add `verify=True` if that matters |

**Recursive transfers** return `files` and `skipped` with reasons. Remote symlinks are skipped, or
downloaded as ordinary files with `follow_symlinks=True`. A server-supplied name containing `/` or
NUL, or an empty one, aborts with `UnsafePathError`. Local symlinks inside the target directory are
never written through.

## Async client

```python
import asyncio
import os
from sftpx import aio


async def main():
    async with aio.connect(
        os.environ["SFTP_HOST"],
        port=int(os.environ["SFTP_PORT"]),
        username=os.environ["SFTP_USER"],
        key_file=os.environ["SFTP_KEY"],
        known_hosts=os.environ["SFTP_KNOWN_HOSTS"],
    ) as sftp:
        await sftp.put("report.csv", "async.csv")
        print(await sftp.listdir("."))


asyncio.run(main())
```

Same names, host-key policy, atomic uploads and name checks for `get`, `put`, `listdir`, `scandir`,
`walk`, `stat`, `lstat`, `exists`, `mkdir`, `makedirs`, `rename`, `remove`, `rmdir`,
`get_recursive` and `put_recursive`. It does not retry, resume or verify by read-back, has no
`getfo`/`putfo`, and ignores `~/.ssh/config`. GSSAPI (Kerberos) is switched off, because asyncssh's GSS
key exchange does not check `known_hosts`.

## Moving from pysftp

```sh
python -m sftpx.codemod src/           # prints a diff
python -m sftpx.codemod src/ --write   # changes the files
```

This turns `import pysftp` into `import sftpx.compat as pysftp` and `from pysftp import ...` into
`from sftpx.compat import ...`. The rest of the code stays as it is. It lists on standard error what
needs a decision, such as `hostkeys = None`, `"pysftp..."` strings or the private
`_sftp` and `_transport`. It reads the source only: a `None` that arrives through a variable is not
noticed. Python 2 files are reported
and skipped. Requirements files are not touched.

### Differences from pysftp

`sftpx.compat` has every public method, property and helper function of pysftp 0.2.9 with the same
parameters. These things differ on purpose:

- `cnopts.hostkeys = None` raises `HostKeysException`. Use
  `cnopts.insecure_disable_host_key_verification = True` if you really want that.
- Host-key failures raise `HostKeyVerificationException`, which is both a `HostKeysException` and an
  `SSHException`. All known key types of a host are considered, not just the first; `[host]:port`
  entries work; `@revoked` keys are refused for every host. Wildcard patterns are not supported here.
- `ConnectionException` is now an `SSHException` and also covers refused connections and failed
  handshakes. A connection lost later may raise `sftpx.ConnectionLostError` (a `ConnectionError`).
- `put`, `putfo`, `put_d` and `put_r` are atomic, so they need permission to create and rename files
  in the target directory. With `confirm=False` they write in place as before.
- `get`, `get_d` and `get_r` replace the local file only when it is complete.
- `get_r` creates `localdir` if needed, drops `..` from the local path, skips broken symlinks and
  symlink loops, and refuses unsafe names from the server.
- `put_d` and `put_r` no longer change the process's working directory, so relative paths work.
  `put_r` skips broken symlinks and loops.
- `exists`, `isdir`, `isfile` and `lexists` raise if the connection is lost instead of returning
  False.
- Without `private_key` and `password`, `id_ecdsa` and `id_ed25519` are tried after `id_rsa`. DSA
  keys are not supported.
- Closing a connection removes only its own log handler, not every paramiko handler.
- There are no submodules (`pysftp.helpers`, `pysftp.exceptions`); the names are in `sftpx.compat`.
- As in pysftp, nothing is retried and there is no timeout unless you set one.

## Limitations

- One `SFTPClient` must not be used from several threads at once.
- Host certificates (`@cert-authority`), jump hosts, proxies and `~/.ssh/config` are not supported.
- An atomic upload creates a new file: owner, ACLs, extended attributes and hard links of the old
  one are not carried over.
- If the connection is lost for good or you press Ctrl-C, a hidden `*.sftpx-tmp` file can stay on
  the server. In the `backup-rename` case it may be the only copy of the old target; after Ctrl-C
  no error names it.
- Two uploads of the same source to the same target with `resume=` at once disturb each other.
- SFTP reports modification times in whole seconds. A remote file that changes between attempts
  without a new size or second is not noticed; use `verify=True`.
- File names that are not valid UTF-8 make paramiko's directory listing fail.
- On a case-insensitive local disk, remote names differing only in case overwrite each other.
- The size and number of files a server sends are not limited.
- If your own code leaks an open paramiko file (from `paramiko_client`) in a reference cycle,
  garbage-collecting it can deadlock on paramiko's internal lock, as in paramiko itself. Close such
  files.
- `sftpx._wire` uses a few private paramiko methods, hence the `<6` bound.

## Performance

One run of `python benchmarks/bench.py`: median of 5 rounds over loopback to the local sshd; macOS
15.7.9 on arm64, Python 3.12.9, paramiko 5.1.0, asyncssh 2.25.0, OpenSSH 9.9p2. The machine was
also doing other work (load average about 7), and other runs gave sftpx and paramiko the lead in
turn. Read it as "about the same for large files", not as a ranking.

| Operation | paramiko | sftpx | sftpx, `verify=True` | sftpx.aio |
|---|---|---|---|---|
| put one 32 MB file | 0.15 s | 0.15 s | 0.28 s | 0.14 s |
| get one 32 MB file | 0.13 s | 0.14 s | 0.29 s | 0.14 s |
| put 200 files of 4 KB | 0.06 s | 0.19 s | | |

Small uploads were slower than with paramiko in every run, by about 2 to 8 times: each file needs
extra requests for the temporary name, fsync and rename. Loopback hides latency, so on a slow link
those extra round trips cost more.

## Tests

```sh
uv venv --python 3.12
uv pip install -e '.[async]' --group dev
.venv/bin/pytest
```

The tests start the real `/usr/sbin/sshd` unprivileged on 127.0.0.1 with a temporary configuration
and temporary keys. A proxy that cuts connections provides the network faults, and a paramiko-based
server provides hostile and limited servers. That sshd cannot check passwords without root, so
password login is tested against the paramiko server only.

The suite passed on macOS with these combinations:

| Python | paramiko | asyncssh |
|---|---|---|
| 3.10 | 3.4.0 | 2.18.0 |
| 3.10, 3.12, 3.13 | 5.1.0 | 2.25.0 |
| 3.12 | 4.0.0 | 2.25.0 |

GitHub Actions also runs the tests on Ubuntu (OpenSSH 10.2) and macOS with the newest paramiko and asyncssh.

Not tested: Windows, SFTP servers other than OpenSSH and paramiko's, high-latency networks, files above 40 MB, keyboard-interactive or two-factor login.

## License

Apache-2.0. See `NOTICE` for the relation to pysftp.
