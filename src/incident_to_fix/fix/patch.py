"""Unified-diff parsing and test/code splitting for Draft_Fix patches.

The verifier needs to know which files a patch touches (for :class:`PathScope`,
Req 9.5) and to split it into a test-only part and a code part so it can prove the
reproduction test fails without the fix and passes with it (Req 9.3).

Only the file-level structure of the diff is parsed; hunk bodies are kept verbatim so
``git apply`` sees exactly what the Fix_Drafter produced.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from pathlib import PurePosixPath

__all__ = [
    "FilePatch",
    "PatchError",
    "is_test_path",
    "join_patch",
    "normalise_patch_path",
    "parse_patch",
    "split_patch",
]

_DEV_NULL = "/dev/null"
_GIT_HEADER = re.compile(r"^diff --git (?P<a>\S+) (?P<b>\S+)\s*$")
_TEST_FILE = re.compile(r"(Tests?|Spec)\.cs$")  # PascalCase suffix: OrderTests.cs


class PatchError(ValueError):
    """Raised when a patch is empty, malformed, or names an unsafe path."""


@dataclass(frozen=True)
class FilePatch:
    """One file's section of a unified diff."""

    old_path: str | None  # None for created files
    new_path: str | None  # None for deleted files
    text: str  # verbatim section, ending with a newline

    @property
    def paths(self) -> tuple[str, ...]:
        """Every repository path this section reads or writes (deduplicated)."""
        out: list[str] = []
        for p in (self.old_path, self.new_path):
            if p is not None and p not in out:
                out.append(p)
        return tuple(out)

    @property
    def is_test(self) -> bool:
        return any(is_test_path(p) for p in self.paths)


def normalise_patch_path(raw: str) -> str | None:
    """Return a safe, repo-relative POSIX path, or ``None`` for ``/dev/null``.

    Strips git's ``a/``/``b/`` prefixes and any trailing tab-separated timestamp.
    Rejects absolute paths, drive letters, and ``..`` traversal.
    """
    path = raw.split("\t", 1)[0].strip()
    if path.startswith('"') and path.endswith('"') and len(path) >= 2:
        path = path[1:-1]
    if path == _DEV_NULL:
        return None
    if path.startswith(("a/", "b/")):
        path = path[2:]
    path = path.replace("\\", "/")
    if not path or path.startswith("/") or re.match(r"^[A-Za-z]:", path):
        raise PatchError(f"patch path must be repository-relative: {raw!r}")
    norm = posixpath.normpath(path)
    if norm == "." or norm == ".." or norm.startswith("../"):
        raise PatchError(f"patch path escapes the repository: {raw!r}")
    return norm


def is_test_path(path: str) -> bool:
    """Heuristic for .NET test files: a ``test``/``tests`` directory, a ``*.Tests``
    project directory, or a ``*Tests.cs`` / ``*Test.cs`` file name."""
    parts = PurePosixPath(path).parts
    for segment in parts[:-1]:
        low = segment.lower()
        if low in {"test", "tests"} or low.endswith((".tests", ".test")):
            return True
    return bool(parts) and _TEST_FILE.search(parts[-1]) is not None


def _split_sections(lines: list[str]) -> list[list[str]]:
    """Split diff lines into one list per file."""
    sections: list[list[str]] = []
    has_git_headers = any(_GIT_HEADER.match(line.rstrip("\r\n")) for line in lines)
    current: list[str] | None = None
    for i, line in enumerate(lines):
        bare = line.rstrip("\r\n")
        starts = False
        if has_git_headers:
            starts = bool(_GIT_HEADER.match(bare))
        elif bare.startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ "):
            starts = True
        if starts:
            current = [line]
            sections.append(current)
        elif current is not None:
            current.append(line)
        elif bare.strip():
            # Preamble text (e.g. a commit message) before the first file is dropped,
            # matching ``git apply``; it never touches a file.
            continue
    return sections


def _section_paths(section: list[str]) -> tuple[str | None, str | None]:
    old: str | None = None
    new: str | None = None
    seen_old = seen_new = False
    header = _GIT_HEADER.match(section[0].rstrip("\r\n"))
    for line in section:
        bare = line.rstrip("\r\n")
        if bare.startswith("@@"):
            break
        if bare.startswith("--- "):
            old, seen_old = normalise_patch_path(bare[4:]), True
        elif bare.startswith("+++ "):
            new, seen_new = normalise_patch_path(bare[4:]), True
        elif bare.startswith("rename from "):
            old, seen_old = normalise_patch_path(bare[len("rename from "):]), True
        elif bare.startswith("rename to "):
            new, seen_new = normalise_patch_path(bare[len("rename to "):]), True
        elif bare.startswith("new file mode"):
            old, seen_old = None, True
        elif bare.startswith("deleted file mode"):
            new, seen_new = None, True
    if header is not None:
        # Mode-only or binary sections carry paths only in the git header.
        if not seen_old:
            old = normalise_patch_path(header.group("a"))
        if not seen_new:
            new = normalise_patch_path(header.group("b"))
    if old is None and new is None:
        raise PatchError("patch section names no file")
    return old, new


def parse_patch(patch: str) -> list[FilePatch]:
    """Parse a unified (optionally git-extended) diff into per-file sections."""
    if not isinstance(patch, str) or not patch.strip():
        raise PatchError("patch is empty")
    lines = patch.splitlines(keepends=True)
    sections = _split_sections(lines)
    if not sections:
        raise PatchError("patch contains no file sections")
    out: list[FilePatch] = []
    for section in sections:
        old, new = _section_paths(section)
        text = "".join(section)
        if not text.endswith("\n"):
            text += "\n"
        out.append(FilePatch(old_path=old, new_path=new, text=text))
    return out


def join_patch(files: list[FilePatch]) -> str:
    return "".join(f.text for f in files)


def split_patch(patch: str) -> tuple[list[FilePatch], list[FilePatch]]:
    """Return ``(test_files, code_files)`` for a patch."""
    files = parse_patch(patch)
    tests = [f for f in files if f.is_test]
    code = [f for f in files if not f.is_test]
    return tests, code
