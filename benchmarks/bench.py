"""Compare sftpx with plain paramiko against a local, unprivileged sshd.

Run from the project root: ``python benchmarks/bench.py``. Uses about 100 MB of temporary
disk space. Loopback has almost no latency, so this shows overhead, not network behaviour.
"""

from __future__ import annotations

import asyncio
import os
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import asyncssh
import paramiko

import sftpx
from sftpx import aio

sys.path.insert(0, str(Path(__file__).parent.parent / "tests"))
from support import USER, Sshd, keygen

MB = 1024 * 1024
ROUNDS = 5
SMALL = 200


def measure(operation) -> float:
    times = []
    for _ in range(ROUNDS):
        started = time.perf_counter()
        operation()
        times.append(time.perf_counter() - started)
    return statistics.median(times)


def main() -> None:
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        host_key, key = keygen(base / "host", "ed25519"), keygen(base / "user", "ed25519")
        server = Sshd(base / "sshd", [host_key], [key])
        try:
            known = base / "known_hosts"
            known.write_text(server.known_hosts_line())
            big = base / "big"
            big.write_bytes(random.Random(1).randbytes(32 * MB))
            tree = base / "tree"
            tree.mkdir()
            for n in range(SMALL):
                (tree / f"{n}").write_bytes(random.Random(n).randbytes(4096))
            options = {
                "port": server.port,
                "username": USER,
                "key_file": key,
                "known_hosts": known,
            }
            ssh = subprocess.run(["ssh", "-V"], capture_output=True, text=True).stderr.strip()
            print(f"{platform.platform()} {platform.machine()}, Python {sys.version.split()[0]}")
            print(f"paramiko {paramiko.__version__}, asyncssh {asyncssh.__version__}, {ssh}")
            print(f"median of {ROUNDS} rounds, loopback\n")
            with sftpx.connect("127.0.0.1", **options) as client:
                raw = client.paramiko_client
                up, down = str(base / "up"), str(base / "down")
                rows = [
                    ("32 MB put, paramiko", 32, lambda: raw.put(str(big), up)),
                    ("32 MB put, sftpx", 32, lambda: client.put(big, up)),
                    ("32 MB put, sftpx verify", 32, lambda: client.put(big, up, verify=True)),
                    ("32 MB get, paramiko", 32, lambda: raw.get(str(big), down)),
                    ("32 MB get, sftpx", 32, lambda: client.get(str(big), down)),
                    (
                        "32 MB get, sftpx verify",
                        32,
                        lambda: client.get(str(big), down, verify=True),
                    ),
                ]
                for name, size, operation in rows:
                    seconds = measure(operation)
                    print(f"{name:32} {seconds:7.3f} s  {size / seconds:7.1f} MB/s")
                names = os.listdir(tree)
                os.mkdir(base / "p")

                def paramiko_small() -> None:
                    for name in names:
                        raw.put(f"{tree}/{name}", f"{base}/p/{name}")

                small = [
                    ("paramiko", paramiko_small),
                    ("sftpx", lambda: client.put_recursive(tree, f"{base}/s")),
                ]
                for name, operation in small:
                    seconds = measure(operation)
                    rate = SMALL / seconds
                    print(f"{SMALL} x 4 KB put, {name:15} {seconds:7.3f} s  {rate:7.0f} files/s")

            async def asynchronous() -> None:
                async with aio.connect("127.0.0.1", **options) as client:
                    for name, operation in (
                        ("put", lambda: client.put(big, up)),
                        ("get", lambda: client.get(str(big), down)),
                    ):
                        times = []
                        for _ in range(ROUNDS):
                            started = time.perf_counter()
                            await operation()
                            times.append(time.perf_counter() - started)
                        seconds = statistics.median(times)
                        label = f"32 MB {name}, sftpx.aio"
                        print(f"{label:32} {seconds:7.3f} s  {32 / seconds:7.1f} MB/s")

            asyncio.run(asynchronous())
        finally:
            server.stop()


if __name__ == "__main__":
    main()
