from __future__ import annotations

import subprocess
import sys

import pytest

from sftpx.codemod import main, rewrite


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("import pysftp\n", "import sftpx.compat as pysftp\n"),
        ("import pysftp as p  # c\n", "import sftpx.compat as p  # c\n"),
        ("import os, pysftp, sys\n", "import os, sftpx.compat as pysftp, sys\n"),
        (
            "from pysftp import Connection, CnOpts as C\n",
            "from sftpx.compat import Connection, CnOpts as C\n",
        ),
        ("from pysftp.exceptions import cd\n", "from sftpx.compat import cd\n"),
        ("from  pysftp  import (\n    cd,\n)\n", "from  sftpx.compat  import (\n    cd,\n)\n"),
        ("import pysftp.helpers as h\n", "import sftpx.compat as h\n"),
        ("x = 'é'; import pysftp; y = 1\r\n", "x = 'é'; import sftpx.compat as pysftp; y = 1\r\n"),
        ("def f():\n\timport pysftp", "def f():\n\timport sftpx.compat as pysftp"),
        ("from \\\n  pysftp import cd\n", "from \\\n  sftpx.compat import cd\n"),
    ],
)
def test_imports(before, after):
    result = rewrite(before)
    assert result.source == after
    assert result.notes == []


@pytest.mark.parametrize(
    "source",
    [
        "import pysftp_ng\n",
        "from . import pysftp\n",
        "# import pysftp\n",
        "import a.pysftp\n",
        "x._transport\n",
    ],
)
def test_unrelated_code_is_untouched(source):
    assert rewrite(source).source == source
    assert rewrite(source).notes == []


@pytest.mark.parametrize(
    ("source", "note"),
    [
        ("import pysftp\nc = pysftp.CnOpts()\nc.hostkeys = None\n", "hostkeys = None"),
        ("import pysftp\nc.hostkeys = None if x else c.hostkeys\n", "hostkeys = None"),
        ("import pysftp\nc.hostkeys, y = None, 1\n", "hostkeys = None"),
        ("import pysftp\nc.hostkeys: object = None\n", "hostkeys = None"),
        ("import pysftp\nsetattr(c, 'hostkeys', None)\n", "hostkeys = None"),
        ("import pysftp\nc._sftp.open('f')\n", "'_sftp' is private"),
        ("import pysftp\nc._transport.set_keepalive(30)\n", "'_transport' is private"),
        ("import pysftp\nclass C(pysftp.Connection):\n    def f(self): self._sftp\n", "private"),
        ("import pysftp\npysftp.DSSKey\n", "no 'DSSKey'"),
        ("from pysftp import *\n", "import *"),
        ("from pysftp import helpers\n", "no submodules"),
        ("import pysftp.helpers\n", "left alone"),
        ("mock.patch('pysftp.Connection')\n", "'pysftp.Connection'"),
    ],
)
def test_notes(source, note):
    notes = rewrite(source).notes
    assert len(notes) == 1
    assert note in notes[0][1]


def test_command_line(tmp_path):
    script = tmp_path / "a.py"
    original = b"# -*- coding: latin-1 -*-\r\nname = '\xe9'\r\nimport pysftp\r\n"
    script.write_bytes(original)
    script.chmod(0o755)
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv/b.py").write_text("import pysftp\n")
    command = [sys.executable, "-m", "sftpx.codemod", str(tmp_path)]

    dry = subprocess.run(command, capture_output=True, text=True, check=True)
    assert "-import pysftp\n+import sftpx.compat as pysftp" in dry.stdout
    assert "use --write" in dry.stderr
    assert script.read_bytes() == original

    subprocess.run([*command, "--write"], check=True, capture_output=True)
    assert script.read_bytes() == original.replace(b"pysftp", b"sftpx.compat as pysftp")
    assert script.stat().st_mode & 0o777 == 0o755
    assert (tmp_path / ".venv/b.py").read_text() == "import pysftp\n"
    again = subprocess.run(command, capture_output=True, text=True, check=True)
    assert again.stdout == ""


def test_unparsable_file_is_reported(tmp_path, capsys):
    (tmp_path / "old.py").write_text("import pysftp\nprint 'python 2'\n")
    (tmp_path / "new.py").write_text("import pysftp\n")
    assert main([str(tmp_path), "--write"]) == 1
    assert "old.py: skipped" in capsys.readouterr().err
    assert "sftpx" in (tmp_path / "new.py").read_text()
    assert "sftpx" not in (tmp_path / "old.py").read_text()
    assert main([str(tmp_path / "missing.py")]) == 1
