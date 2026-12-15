"""Turn files, folders, archives and stdin into a stream of LogLines."""

from __future__ import annotations

import gzip
import io
import itertools
import sys
import zipfile
from pathlib import Path
from typing import Iterable, Iterator, List, Tuple

from .models import LogLine

# Things inside a bugreport or log folder that are never text logs.
SKIP_SUFFIXES = {
    ".pb", ".proto", ".png", ".jpg", ".jpeg", ".webp", ".gif", ".zip", ".img",
    ".bin", ".so", ".apk", ".jar", ".dex", ".odex", ".vdex", ".art", ".db",
    ".sqlite", ".tar", ".xz", ".7z", ".mp4", ".hprof",
}

Source = Tuple[str, Iterable[str]]


class LoadError(Exception):
    pass


def _looks_binary(head: bytes) -> bool:
    if not head:
        return False
    if b"\x00" in head:
        return True
    # Lots of non-text bytes means it is not a log.
    text_chars = bytes(range(32, 127)) + b"\n\r\t\b\f\x1b"
    nontext = head.translate(None, text_chars)
    # UTF-8 multibyte content is fine; only reject when it's mostly junk.
    return len(nontext) / len(head) > 0.30 and not _is_utf8(head)


def _is_utf8(data: bytes) -> bool:
    try:
        data.decode("utf-8")
        return True
    except UnicodeDecodeError as exc:
        # A truncated multibyte char at the end of the sample is still UTF-8.
        return exc.start >= len(data) - 3


def _text_lines(raw: io.BufferedIOBase) -> Iterator[str]:
    with io.TextIOWrapper(raw, encoding="utf-8", errors="replace", newline="") as fh:
        for line in fh:
            yield line


def _file_source(path: Path) -> Iterator[Source]:
    if path.suffix.lower() == ".gz":
        with gzip.open(path, "rb") as fh:
            if _looks_binary(fh.read(4096)):
                return
        yield str(path), _text_lines(gzip.open(path, "rb"))
        return
    if path.suffix.lower() in SKIP_SUFFIXES:
        return
    with open(path, "rb") as fh:
        if _looks_binary(fh.read(4096)):
            return
    yield str(path), _text_lines(open(path, "rb"))


def _zip_sources(path: Path) -> Iterator[Source]:
    zf = zipfile.ZipFile(path)
    for info in sorted(zf.infolist(), key=lambda i: i.filename):
        if info.is_dir():
            continue
        name = info.filename
        suffix = Path(name).suffix.lower()
        if suffix in SKIP_SUFFIXES:
            continue
        with zf.open(info) as member:
            if _looks_binary(member.read(4096)):
                continue
        yield f"{path.name}!{name}", _text_lines(zf.open(info))


def sources_from_path(path: str) -> Iterator[Source]:
    """Yield (source_name, lines) for one CLI argument."""
    if path == "-":
        yield "<stdin>", sys.stdin
        return
    p = Path(path)
    if not p.exists():
        raise LoadError(f"no such file or directory: {path}")
    if p.is_dir():
        for child in sorted(p.rglob("*")):
            if child.is_file():
                yield from sources_from_path(str(child))
        return
    if p.suffix.lower() == ".zip" or zipfile.is_zipfile(p):
        yield from _zip_sources(p)
        return
    yield from _file_source(p)


def iter_lines(sources: Iterable[Source]) -> Iterator[LogLine]:
    seq = itertools.count(1)
    for name, lines in sources:
        for lineno, raw in enumerate(lines, 1):
            yield LogLine(name, lineno, raw.rstrip("\r\n"), next(seq))


def sources_from_paths(paths: List[str]) -> Iterator[Source]:
    for path in paths:
        yield from sources_from_path(path)
