"""Capture README screenshots from the sanitised demo evidence in ``docs/samples/``.

Renders four artefacts into simple, self-contained HTML pages (every character of the
source text is HTML-escaped; no scripts, no external resources) and captures each page
with headless Microsoft Edge. Only files that ``scripts/build_demo_evidence.py`` has
already path-sanitised are used, and each one is re-checked with
:func:`incident_to_fix.eval.report.sanitize_text` before rendering, so no local path,
user name or organisation folder can appear in a screenshot.

Usage (from the kit root, after ``scripts/build_demo_evidence.py``)::

    .venv/Scripts/python.exe scripts/capture_screens.py              # writes docs/screenshots/*.png
    .venv/Scripts/python.exe scripts/capture_screens.py --keep-html  # also keep the HTML pages

Outputs (``--out``, default ``docs/screenshots``):

* ``01-run.png``: the headless ``i2f run`` console for INC-002 (start and close of the run)
* ``02-rca.png``: the rendered RCA_Report Markdown
* ``03-approval.png``: the Approval_Gate packet (Draft_Fix diff, test results, confidence)
* ``04-eval.png``: the evaluation results (aggregate and per-incident tables)

Standard library only (plus the kit's own ``sanitize_text``). Exit code 2 when Edge is not
installed; the existing PNGs are then left untouched.
"""

from __future__ import annotations

import argparse
import html
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from incident_to_fix.eval.report import sanitize_text  # noqa: E402

SAMPLES = ROOT / "docs" / "samples"
DEFAULT_EVAL = "20261202T125447Z-scripted-demo-v1"
EDGE_CANDIDATES = (
    Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Microsoft/Edge/Application/msedge.exe",
    Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Microsoft/Edge/Application/msedge.exe",
)

CSS = """
body { margin: 0; font-family: 'Segoe UI', Arial, sans-serif; background: #f3f4f6; color: #1f2937; }
.frame { margin: 18px; border-radius: 8px; overflow: hidden; box-shadow: 0 2px 10px rgba(0,0,0,.25); }
.bar { background: #2d2d30; color: #d4d4d4; font-size: 13px; padding: 7px 14px; }
.bar b { color: #fff; font-weight: 600; }
.term { background: #1e1e1e; color: #d4d4d4; font: 14px/1.45 Consolas, 'Cascadia Mono', monospace;
        padding: 14px 18px; white-space: pre-wrap; word-break: break-word; margin: 0; }
.term .hl { color: #4ec9b0; } .term .warn { color: #dcdcaa; } .term .dim { color: #808080; }
.term .add { color: #6a9955; } .term .del { color: #f14c4c; } .term .hdr { color: #569cd6; }
.doc { background: #fff; padding: 18px 30px; font-size: 15px; line-height: 1.5; }
.doc h1 { font-size: 26px; border-bottom: 1px solid #e5e7eb; padding-bottom: 6px; }
.doc h2 { font-size: 19px; border-bottom: 1px solid #e5e7eb; padding-bottom: 4px; margin-top: 22px; }
.doc h3 { font-size: 16px; margin-top: 16px; }
.doc blockquote { margin: 10px 0; padding: 6px 14px; border-left: 4px solid #d97706; background: #fffbeb; }
.doc code { font-family: Consolas, monospace; background: #f3f4f6; padding: 1px 4px; border-radius: 3px; font-size: 13px; }
.doc pre { background: #f6f8fa; padding: 10px; border-radius: 6px; white-space: pre-wrap; font-size: 13px; }
.doc pre code { background: none; padding: 0; }
.doc table { border-collapse: collapse; margin: 10px 0; font-size: 13px; }
.doc th, .doc td { border: 1px solid #d1d5db; padding: 4px 8px; text-align: left; }
.doc th { background: #f3f4f6; }
"""


def _read(rel: str) -> str:
    text = (SAMPLES / rel).read_text(encoding="utf-8")
    if sanitize_text(text, workspace=ROOT) != text:
        sys.exit(f"docs/samples/{rel} is not sanitised; run scripts/build_demo_evidence.py first")
    return text


def _page(title: str, body: str) -> str:
    return (f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{html.escape(title)}</title>"
            f"<style>{CSS}</style></head><body>{body}</body></html>")


def _terminal(title: str, lines: list[str]) -> str:
    out = []
    for raw in lines:
        esc = html.escape(raw)
        if raw.startswith("$ "):
            esc = f"<span class='warn'>{esc}</span>"
        elif raw.startswith(("+++", "---", "diff --git", "@@")):
            esc = f"<span class='hdr'>{esc}</span>"
        elif raw.startswith("+"):
            esc = f"<span class='add'>{esc}</span>"
        elif raw.startswith("-"):
            esc = f"<span class='del'>{esc}</span>"
        elif raw.startswith(("=====", "APPROVAL GATE")) or re.match(r"^(state|result|verification|approval_mode|draft PR)", raw):
            esc = f"<span class='hl'>{esc}</span>"
        elif raw.startswith("[...]"):
            esc = f"<span class='dim'>{esc}</span>"
        out.append(esc)
    body = (f"<div class='frame'><div class='bar'><b>{html.escape(title)}</b></div>"
            f"<pre class='term'>{chr(10).join(out)}</pre></div>")
    return _page(title, body)


_INLINE_CODE = re.compile(r"`([^`]+)`")
_BOLD = re.compile(r"\*\*(.+?)\*\*")
_LINK = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")


def _inline(text: str) -> str:
    """Escape first, then apply code, bold and link-text markup on the escaped string."""
    esc = html.escape(text)
    esc = _INLINE_CODE.sub(lambda m: f"<code>{m.group(1)}</code>", esc)
    esc = _BOLD.sub(lambda m: f"<b>{m.group(1)}</b>", esc)
    return _LINK.sub(lambda m: f"<u>{m.group(1)}</u>", esc)  # link text only, no href


def markdown_to_html(md: str) -> str:
    """Minimal Markdown subset: headings, quotes, lists, fenced code, tables, paragraphs."""
    out: list[str] = []
    lines = md.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            block = []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                block.append(lines[i])
                i += 1
            out.append(f"<pre><code>{html.escape(chr(10).join(block))}</code></pre>")
        elif m := re.match(r"^(#{1,6}) (.*)$", line):
            n = len(m.group(1))
            out.append(f"<h{n}>{_inline(m.group(2))}</h{n}>")
        elif line.startswith(">"):
            quote = []
            while i < len(lines) and lines[i].startswith(">"):
                quote.append(_inline(lines[i].lstrip(">").strip()))
                i += 1
            out.append(f"<blockquote>{'<br>'.join(q for q in quote if q)}</blockquote>")
            continue
        elif line.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                if not all(re.fullmatch(r":?-{3,}:?", c) for c in cells):
                    rows.append(cells)
                i += 1
            head, *rest = rows
            th = "".join(f"<th>{_inline(c)}</th>" for c in head)
            trs = "".join("<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in r) + "</tr>" for r in rest)
            out.append(f"<table><tr>{th}</tr>{trs}</table>")
            continue
        elif re.match(r"^\s*- ", line):
            items = []
            while i < len(lines) and re.match(r"^\s*- ", lines[i]):
                depth = (len(lines[i]) - len(lines[i].lstrip())) // 2
                items.append(f"<li style='margin-left:{depth * 22}px'>{_inline(lines[i].strip()[2:])}</li>")
                i += 1
            out.append(f"<ul>{''.join(items)}</ul>")
            continue
        elif line.strip():
            out.append(f"<p>{_inline(line)}</p>")
        i += 1
    return "\n".join(out)


def _doc(title: str, md: str) -> str:
    body = (f"<div class='frame'><div class='bar'><b>{html.escape(title)}</b></div>"
            f"<div class='doc'>{markdown_to_html(md)}</div></div>")
    return _page(title, body)


def _section(text: str, start: str, end: str | None) -> list[str]:
    lines = text.splitlines()
    a = next(i for i, ln in enumerate(lines) if ln.startswith(start))
    b = next((i for i, ln in enumerate(lines) if end and i > a and ln.startswith(end)), len(lines))
    return lines[a:b]


def build_pages(eval_stem: str) -> dict[str, tuple[str, int]]:
    """``{png name: (html, window height)}``."""
    console = _read("run/console.txt")
    lines = console.splitlines()
    gate = next(i for i, ln in enumerate(lines) if ln.startswith("APPROVAL GATE"))
    tail = _section(console, "verification:", None)
    run_cmd = ("$ i2f run --incident dataset/incidents/INC-002/incident.json "
               "--replay-dir tests/fixtures/replay/INC-002 --automated")
    run_lines = [run_cmd, *lines[: gate + 2],
                 "[...] RCA_Report, Draft_Fix diff and test results (see 03-approval) [...]", "", *tail]

    diff = _section(console, "--- Draft_Fix diff ---", "--- Test results ---")
    blocks: list[list[str]] = []
    for ln in diff[1:]:
        if ln.startswith("diff --git") or not blocks:
            blocks.append([])
        blocks[-1].append(ln)
    keep = [b for b in blocks if b[0].endswith(KEEP_DIFF_FILES)]
    shown = [ln for b in keep for ln in b]
    while shown and not shown[-1].strip():
        shown.pop()
    packet = [*lines[gate - 1: gate + 2], "[...] RCA_Report (see 02-rca) [...]", "", diff[0], *shown,
              f"[...] {len(blocks) - len(keep)} more files in the Draft_Fix (docs/samples/pr/fix.patch) [...]",
              "", *_section(console, "--- Test results ---", "verification:"), *tail[:4]]

    rca = _read("rca/INC-002.rca.md")
    head, _, rest = rca.partition("\n## Schema version")
    body = rest[rest.index("\n## Summary"):] if "\n## Summary" in rest else rest
    rca_view = head + body.split("\n## Evidence (evidence)")[0]
    ev = _read(f"eval/{eval_stem}.md")
    ev_body = ev.split("\n### Baseline comparison")[0]
    return {
        "01-run.png": (_terminal("i2f run (INC-002, headless, scripted demo fixtures)", run_lines), 520),
        "02-rca.png": (_doc("RCA_Report INC-002 (rendered Markdown, excerpt)", rca_view), 1000),
        "03-approval.png": (_terminal("Approval_Gate packet (INC-002, excerpt)", packet), 1800),
        "04-eval.png": (_doc(f"Evaluation results {eval_stem}", ev_body), 1480),
    }


#: Draft_Fix files shown in the approval screenshot (the fix and its new test).
KEEP_DIFF_FILES = ("src/Shared.Contracts/OrderPlaced.cs", "tests/Shared.Tests/OrderPlacedContractTests.cs")


def find_edge() -> Path | None:
    found = shutil.which("msedge")
    if found:
        return Path(found)
    return next((p for p in EDGE_CANDIDATES if p.is_file()), None)


def capture(edge: Path, page: Path, png: Path, height: int, profile: Path) -> None:
    png.unlink(missing_ok=True)
    cmd = [str(edge), "--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run",
           "--disable-extensions", f"--user-data-dir={profile}", f"--screenshot={png}",
           f"--window-size=1400,{height}", page.as_uri()]
    # No pipes: Edge's child processes inherit handles and would keep a pipe open.
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)  # noqa: S603
    try:
        proc.wait(timeout=120)
    except subprocess.TimeoutExpired:
        proc.kill()
    if not png.is_file() or png.stat().st_size == 0:
        sys.exit(f"Edge did not write {png.name}")
    print(f"wrote {png.relative_to(ROOT).as_posix()} ({png.stat().st_size} bytes)")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", type=Path, default=ROOT / "docs" / "screenshots")
    ap.add_argument("--eval-stem", default=DEFAULT_EVAL)
    ap.add_argument("--keep-html", action="store_true", help="Keep the HTML pages next to the PNGs.")
    args = ap.parse_args()

    edge = find_edge()
    if edge is None:
        print("Microsoft Edge not found; screenshots not captured (placeholders left).", file=sys.stderr)
        sys.exit(2)
    pages = build_pages(args.eval_stem)
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="i2f-screens-"))
    try:
        for name, (doc, height) in pages.items():
            page = tmp / name.replace(".png", ".html")
            page.write_text(doc, encoding="utf-8")
            capture(edge, page, out / name, height, tmp / f"profile-{name[:2]}")
            if args.keep_html:
                shutil.copy2(page, out / page.name)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
