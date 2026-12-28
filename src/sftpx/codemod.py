"""Rewrite ``import pysftp`` to ``sftpx.compat``.

``python -m sftpx.codemod PATH...`` prints a diff; ``--write`` changes the files. Only the
import statements are edited. Things that need a decision are reported on standard error.
"""

from __future__ import annotations

import argparse
import ast
import difflib
import io
import os
import re
import sys
import tempfile
import tokenize
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field

from . import compat

_SKIPPED_DIRS = {"__pycache__", "node_modules", "site-packages", "venv", "build", "dist"}
_PRIVATE = {"_cnopts", "_sftp", "_sftp_live", "_tconnect", "_transport"}
_SUBMODULES = {"exceptions", "helpers"}
_FROM = re.compile(rb"from((?:\s|\\\r?\n)+)pysftp(?:\.(?:exceptions|helpers))?(?![\w.])")


@dataclass
class Rewrite:
    """The new source and ``(line, message)`` notes about what needs a human."""

    source: str
    notes: list[tuple[int, str]] = field(default_factory=list)


def rewrite(source: str) -> Rewrite:
    """Return the source with pysftp imports replaced. Raises SyntaxError if it is invalid."""
    tree = ast.parse(source)
    lines = [line.encode() for line in re.findall(r"[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+", source)]
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line))
    data = b"".join(lines)
    result = Rewrite(source)
    edits: list[tuple[int, int, bytes]] = []
    modules: set[str] = set()

    def note(node: ast.AST, message: str) -> None:
        result.notes.append((getattr(node, "lineno", 0), message))

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                package, _, submodule = alias.name.partition(".")
                if package != "pysftp":
                    continue
                if submodule and (submodule not in _SUBMODULES or alias.asname is None):
                    note(alias, f"'import {alias.name}' was left alone; import from sftpx.compat")
                    continue
                name = alias.asname or "pysftp"
                modules.add(name)
                start = starts[alias.lineno - 1] + alias.col_offset
                end = starts[(alias.end_lineno or 0) - 1] + (alias.end_col_offset or 0)
                edits.append((start, end, f"sftpx.compat as {name}".encode()))
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            package, _, submodule = (node.module or "").partition(".")
            if package != "pysftp" or submodule not in {"", *_SUBMODULES}:
                continue
            names = {alias.name for alias in node.names}
            if not submodule and names & _SUBMODULES:
                note(node, "sftpx.compat has no submodules; import the names themselves")
                continue
            for name in sorted(names - set(compat.__all__)):
                what = "'import *' brings in fewer names" if name == "*" else f"no {name!r}"
                note(node, f"sftpx.compat: {what}")
            start = starts[node.lineno - 1] + node.col_offset
            match = _FROM.match(data, start)
            if match is None:  # pragma: no cover - the parser saw this statement
                note(node, "could not rewrite this import")
                continue
            edits.append((start, match.end(), b"from" + match[1] + b"sftpx.compat"))

    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            if node.value.id in modules and node.attr not in compat.__all__:
                note(node, f"sftpx.compat has no {node.attr!r}")
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.Call)) and _unsets_hostkeys(node):
            note(
                node,
                "'hostkeys = None' now raises HostKeysException; load the server's key, or "
                "set insecure_disable_host_key_verification = True to accept any key",
            )
        elif (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and re.match(r"pysftp(\.\w+)*$", node.value)
        ):
            note(node, f"the string {node.value!r} may refer to the old module")

    # Other libraries have attributes with these names too.
    for private in _private_uses(tree) if "pysftp" in source else []:
        note(private, f"{private.attr!r} is private in pysftp and differs in sftpx.compat")

    for start, end, replacement in sorted(edits, reverse=True):
        data = data[:start] + replacement + data[end:]
    result.source = data.decode()
    result.notes.sort()
    return result


def _unsets_hostkeys(node: ast.Assign | ast.AnnAssign | ast.Call) -> bool:
    """Tell whether a statement or ``setattr`` may set an attribute ``hostkeys`` to None."""
    if isinstance(node, ast.Call):
        name = node.func.attr if isinstance(node.func, ast.Attribute) else None
        name = node.func.id if isinstance(node.func, ast.Name) else name
        if name != "setattr" or len(node.args) != 3:
            return False
        attribute, value = node.args[1:]
        named = isinstance(attribute, ast.Constant) and attribute.value == "hostkeys"
        return named and _may_be_none(value)
    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
    return node.value is not None and any(_pair_unsets(t, node.value) for t in targets)


def _pair_unsets(target: ast.expr, value: ast.expr) -> bool:
    if isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)):
        return any(_pair_unsets(t, v) for t, v in zip(target.elts, value.elts, strict=False))
    is_hostkeys = isinstance(target, ast.Attribute) and target.attr == "hostkeys"
    return is_hostkeys and _may_be_none(value)


def _may_be_none(value: ast.expr) -> bool:
    if isinstance(value, ast.IfExp):
        return _may_be_none(value.body) or _may_be_none(value.orelse)
    if isinstance(value, ast.BoolOp):
        return any(_may_be_none(v) for v in value.values)
    return isinstance(value, ast.Constant) and value.value is None


def _private_uses(tree: ast.AST) -> list[ast.Attribute]:
    """Find uses of pysftp's private attributes.

    ``self._sftp`` is usually the program's own attribute, so with ``self`` it only counts
    inside a class derived from ``Connection``.
    """
    own: set[ast.AST] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            bases = [ast.unparse(base).rpartition(".")[2] for base in node.bases]
            if "Connection" in bases:
                own.update(ast.walk(node))
    return [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute)
        and node.attr in _PRIVATE
        and (node in own or not (isinstance(node.value, ast.Name) and node.value.id == "self"))
    ]


def python_files(path: str) -> Iterator[str]:
    """Yield the path itself, or the .py files below a directory, without following links."""
    if not os.path.isdir(path):
        yield path
        return
    for folder, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d not in _SKIPPED_DIRS and not d.startswith("."))
        for name in sorted(files):
            full = os.path.join(folder, name)
            if name.endswith((".py", ".pyi")) and not os.path.islink(full):
                yield full


def _replace_file(path: str, data: bytes) -> None:
    path = os.path.realpath(path)
    handle, temporary = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".sftpx-codemod-")
    try:
        with os.fdopen(handle, "wb") as out:
            out.write(data)
        os.chmod(temporary, os.stat(path).st_mode & 0o7777)
        os.replace(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line. Returns 1 if a file could not be read or parsed."""
    parser = argparse.ArgumentParser(
        prog="python -m sftpx.codemod",
        description="Rewrite 'import pysftp' to sftpx.compat. Prints a diff unless --write.",
    )
    parser.add_argument("paths", nargs="+", metavar="PATH", help="a file or directory")
    parser.add_argument("--write", action="store_true", help="change the files")
    options = parser.parse_args(argv)
    failed = False
    changed = 0
    for path in (file for root in options.paths for file in python_files(root)):
        try:
            with open(path, "rb") as handle:
                raw = handle.read()
            if b"pysftp" not in raw:
                continue
            encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
            source = raw.decode(encoding)
            result = rewrite(source)
        except (OSError, SyntaxError, ValueError) as exc:
            print(f"{path}: skipped: {exc}", file=sys.stderr)
            failed = True
            continue
        for line, message in result.notes:
            print(f"{path}:{line}: {message}", file=sys.stderr)
        if result.source == source:
            continue
        changed += 1
        if options.write:
            _replace_file(path, result.source.encode(encoding))
            print(f"rewrote {path}")
        else:
            for text in difflib.unified_diff(
                source.splitlines(), result.source.splitlines(), path, path, lineterm=""
            ):
                print(text)
    if changed and not options.write:
        print(f"{changed} file(s) would change; use --write to apply", file=sys.stderr)
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
