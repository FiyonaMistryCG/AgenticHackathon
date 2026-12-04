"""Every relative link and image in README.md and docs/**/*.md resolves to a real file,
and every ``#anchor`` into a Markdown file names an existing heading."""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import unquote

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOCS = [ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md"))]
_LINK = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
_FENCE = re.compile(r"^```.*?^```", re.MULTILINE | re.DOTALL)
_INLINE_CODE = re.compile(r"`[^`\n]*`")


def _slug(heading: str) -> str:
    """GitHub/GitLab heading anchor."""
    text = re.sub(r"[`*_]", "", heading.strip().lower())
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def _anchors(md: Path) -> set[str]:
    text = _FENCE.sub("", md.read_text(encoding="utf-8"))
    return {_slug(m.group(1)) for m in re.finditer(r"^#{1,6} (.+)$", text, re.MULTILINE)}


def _links(md: Path) -> list[str]:
    text = _INLINE_CODE.sub("", _FENCE.sub("", md.read_text(encoding="utf-8")))
    return [m.group(1) for m in _LINK.finditer(text)]


@pytest.mark.parametrize("md", DOCS, ids=lambda p: p.relative_to(ROOT).as_posix())
def test_relative_links_resolve(md: Path) -> None:
    broken = []
    for target in _links(md):
        if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.IGNORECASE):  # http:, mailto:, ...
            continue
        path_part, _, anchor = target.partition("#")
        dest = md if not path_part else (md.parent / unquote(path_part)).resolve()
        if not dest.exists():
            broken.append(target)
        elif anchor and dest.suffix == ".md" and anchor not in _anchors(dest):
            broken.append(target)
    assert not broken, f"{md.relative_to(ROOT)}: broken links {broken}"


def test_docs_are_linked_from_readme() -> None:
    links = set(_links(ROOT / "README.md"))
    for name in ("architecture", "configuration", "cli", "governed-mode", "troubleshooting",
                 "publishing"):
        assert f"docs/{name}.md" in links, name


def test_readme_keeps_models_table_markers_and_screenshots() -> None:
    from incident_to_fix.eval.report import END_MARKER, START_MARKER

    text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert text.index(START_MARKER) < text.index(END_MARKER)
    assert "docs/screenshots/01-run.png" in text
    for png in ("01-run", "02-rca", "03-approval", "04-eval"):
        p = ROOT / "docs" / "screenshots" / f"{png}.png"
        assert p.is_file() and p.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n", png
