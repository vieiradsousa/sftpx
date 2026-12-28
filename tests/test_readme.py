"""Runs the README's Python blocks exactly as written, against the real sshd."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

from support import USER

README = Path(__file__).parent.parent / "README.md"


def test_readme_examples(sshd, keys, known_hosts, tmp_path, isolated_home, monkeypatch):
    blocks = re.findall(r"```python\n(.*?)```", README.read_text(), re.DOTALL)
    assert len(blocks) == 2
    for name, value in {
        "SFTP_HOST": "127.0.0.1",
        "SFTP_PORT": str(sshd.port),
        "SFTP_USER": USER,
        "SFTP_KEY": str(keys.ed25519),
        "SFTP_KNOWN_HOSTS": str(known_hosts),
    }.items():
        monkeypatch.setenv(name, value)
    outputs = []
    for block in blocks:
        done = subprocess.run(
            [sys.executable, "-c", block], cwd=tmp_path, capture_output=True, text=True
        )
        assert done.returncode == 0, done.stderr
        outputs.append(done.stdout)
    assert "['report.csv']" in outputs[0]
    assert (tmp_path / "copy.csv").read_text() == "id,amount\n1,10\n"
    assert (tmp_path / "download/2026/report.csv").exists()
    assert "async.csv" in outputs[1]
    assert (sshd.start_dir / "sftpx-demo/2026/report.csv").exists()  # not in the real home
