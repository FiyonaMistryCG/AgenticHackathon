"""Build the README demonstration evidence under ``docs/samples/`` (task 20.1, Req 16.3/16.4).

Every artefact comes from a real headless Incident_Run (mock adapters, replay fixtures
recorded from the scripted demo provider, real masking / audit chain / RCA validation /
dotnet fix verification / Approval_Gate / mock draft PR) plus the latest evaluation result.
Every file written passes through :func:`incident_to_fix.eval.report.sanitize_text`, so no
local path, user name or organisation folder is published (hackathon privacy rule 6.2).

Usage (from the kit root)::

    .venv/Scripts/python.exe scripts/build_demo_evidence.py            # fresh run (needs dotnet)
    .venv/Scripts/python.exe scripts/build_demo_evidence.py --from-run <runs-dir>/<run_id>

Outputs (``--out``, default ``docs/samples``):

* ``rca/INC-002.rca.json`` / ``rca/INC-002.rca.md``: the RCA_Report accepted by ``submit_rca``
* ``pr/description.md``, ``pr/fix.patch``, ``pr/branch.txt``: the draft PR from the mock adapter
* ``run/console.txt``: headless ``i2f run`` transcript including the Approval_Gate packet
* ``audit/audit-trail-excerpt.jsonl``: selected full audit entries (hashes kept)
* ``audit/audit-trail-summary.md``: one line per audit entry of the run
* ``audit/verification-report.json`` / ``.txt``: ``i2f audit verify`` result
* ``eval/<latest>.json`` / ``.md``: the latest evaluation result
* ``screenshots/README.md``: placeholders for screenshots and the demo-video link
* ``README.md``: index of the above
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from incident_to_fix.audit import AuditTrail  # noqa: E402
from incident_to_fix.eval.report import _path_variants, sanitize_text  # noqa: E402
from incident_to_fix.rca import from_json, render_markdown  # noqa: E402

DEFAULT_INCIDENT = "INC-002"
DEFAULT_EVAL = "20261202T125447Z-scripted-demo-v1"
RUN_ID_RE = re.compile(r"^run_id: (run_\S+)$", re.MULTILINE)
#: Audit kinds whose full entries go into the excerpt (model prompts are too large).
EXCERPT_KINDS = {
    "run_started", "agent_invoked", "adapter_call", "tool_call", "tool_blocked", "mask_counts",
    "specialist_failed", "rca_validation_failed", "fix_build", "fix_test",
    "approval_requested", "approval_decision", "external_write", "run_halted", "run_closed",
    "run_failed",
}
MAX_EXCERPT_ENTRY_CHARS = 3000


#: Runs directory of the source run; its spellings become ``<runs-dir>`` before sanitising.
_RUNS_DIRS: list[Path] = []


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    for runs in _RUNS_DIRS:
        for v in _path_variants(runs):
            text = text.replace(v, "<runs-dir>")
    clean = sanitize_text(text, workspace=ROOT)
    if not clean.endswith("\n"):
        clean += "\n"
    path.write_text(clean, encoding="utf-8", newline="\n")
    print(f"wrote {path.relative_to(ROOT).as_posix()}")


def _cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "incident_to_fix.cli", *args],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace",
    )


def fresh_run(incident: str, runs_dir: Path) -> tuple[Path, str]:
    """Run ``i2f run`` headless with replay fixtures and automated approval."""
    inc_dir = ROOT / "dataset" / "incidents" / incident
    inc_file = inc_dir / "incident.json" if (inc_dir / "incident.json").exists() else inc_dir / "ticket.md"
    args = ["run", "--incident", inc_file.relative_to(ROOT).as_posix(), "--automated",
            "--replay-dir", f"tests/fixtures/replay/{incident}", "--runs-dir", str(runs_dir)]
    print("> i2f " + " ".join(args[:-1]) + " <temp-runs-dir>")
    proc = _cli(*args)
    console = proc.stdout + (f"\n[stderr]\n{proc.stderr}" if proc.stderr.strip() else "")
    m = RUN_ID_RE.search(proc.stdout)
    if proc.returncode != 0 or not m:
        sys.exit(f"i2f run failed (exit {proc.returncode}):\n{console}")
    return runs_dir / m.group(1), console


def extract_rca(entries: list, run_id: str) -> dict:
    """The RCA the orchestrator passed to ``submit_rca`` (last attempt), from the audit trail."""
    rca = None
    for e in entries:
        if e.kind != "model_output" or e.payload.get("agent") != "i2f-orchestrator":
            continue
        try:
            call = json.loads(e.payload.get("content") or "")
        except json.JSONDecodeError:
            continue
        if isinstance(call, dict) and call.get("tool") == "submit_rca":
            rca = call.get("arguments", {}).get("rca")
    if not isinstance(rca, dict):
        sys.exit("no submit_rca call found in the audit trail")
    rca["run_id"] = run_id  # the run identifier is masked as <RUN_ID> in model traffic
    return from_json(json.dumps(rca)).to_dict()  # strict schema parse


def _brief(payload: dict) -> str:
    keys = ("tool", "action", "agent", "phase", "result", "decision", "outcome", "route")
    parts = [f"{k}={payload[k]}" for k in keys if isinstance(payload.get(k), (str, int, bool))]
    return ", ".join(parts)


def audit_artefacts(run_dir: Path, out: Path) -> tuple[list, dict]:
    trail = AuditTrail(run_dir.parent)
    run_id = run_dir.name
    entries = list(trail.entries(run_id))
    excerpt = []
    for e in entries:
        line = json.dumps(e.model_dump(mode="json"), sort_keys=True, ensure_ascii=False)
        if str(e.kind) in EXCERPT_KINDS and len(line) <= MAX_EXCERPT_ENTRY_CHARS:
            excerpt.append(line)
    _write(out / "audit" / "audit-trail-excerpt.jsonl", "\n".join(excerpt))

    rows = ["# Audit trail summary", "",
            f"Run `{run_id}`: {len(entries)} hash-chained entries. Model prompts and replies "
            "(`model_input` / `model_output`) are recorded masked in the full trail and omitted "
            "from the excerpt for size, as are entries over "
            f"{MAX_EXCERPT_ENTRY_CHARS} characters. `audit-trail-excerpt.jsonl` holds the "
            f"remaining {len(excerpt)} entries in full. Local paths in the excerpt are sanitised for "
            "publication, so a sanitised entry no longer matches its `entry_hash`; the "
            "verification report was computed on the original trail.",
            "", "| seq | ts (UTC) | kind | actor | detail | entry_hash |", "|---|---|---|---|---|---|"]
    for e in entries:
        rows.append(f"| {e.seq} | {e.ts.isoformat()} | {e.kind} | {e.actor} | "
                    f"{_brief(e.payload).replace('|', '/')} | `{e.entry_hash[:12]}...` |")
    _write(out / "audit" / "audit-trail-summary.md", "\n".join(rows))

    report = trail.verify(run_id).model_dump(mode="json")
    _write(out / "audit" / "verification-report.json", json.dumps(report, indent=2))
    proc = _cli("audit", "verify", "--run", run_id, "--runs-dir", str(run_dir.parent))
    _write(out / "audit" / "verification-report.txt",
           f"> i2f audit verify --run {run_id}\n{proc.stdout}")
    if not report["intact"]:
        sys.exit(f"audit chain broken: {report}")
    return entries, report


def screenshots_readme() -> str:
    return """# Screenshots and demo video

Captured by `scripts/capture_screens.py`, which renders the path-sanitised artefacts in
`docs/samples/` as HTML (every character escaped) and screenshots them with headless
Microsoft Edge. No local path, user name or organisation folder appears in them.
Re-run it after `scripts/build_demo_evidence.py` so the run ID matches.

| File | Shows | Source |
|---|---|---|
| [01-run.png](../../screenshots/01-run.png) | Headless `i2f run` for INC-002: model label, run_id, gate, verification, closed state | [run/console.txt](../run/console.txt) |
| [02-rca.png](../../screenshots/02-rca.png) | Rendered RCA_Report: AI-generated banner, summary, category, root cause, timeline | [rca/INC-002.rca.md](../rca/INC-002.rca.md) |
| [03-approval.png](../../screenshots/03-approval.png) | Approval_Gate packet: Draft_Fix diff (fix and new test), test results, confidence | [run/console.txt](../run/console.txt) |
| [04-eval.png](../../screenshots/04-eval.png) | Evaluation results: caveats, aggregate and per-incident metrics | [eval/](../eval/) |

![i2f run](../../screenshots/01-run.png)

![RCA_Report](../../screenshots/02-rca.png)

![Approval_Gate packet](../../screenshots/03-approval.png)

![Evaluation results](../../screenshots/04-eval.png)

Demo video (end-to-end run through the Approval_Gate): `<demo-video-link>`
"""


def index_readme(incident: str, run_id: str, eval_stem: str, report: dict, n_entries: int) -> str:
    return f"""# Demonstration evidence

Generated by `scripts/build_demo_evidence.py` from one real headless run of `{incident}`
(run `{run_id}`) and the latest evaluation result. All files were path-sanitised.

> Model replies in this run were **replayed from scripted demo fixtures**
> (`scripted-demo-v1`), not produced by a Foundation_Model. Everything else is the real
> pipeline: mock adapters over the Synthetic_Dataset, masking at the tool boundary, the
> audit hash chain, RCA schema and evidence validation, fix verification with `dotnet` in
> an isolated worktree, the Approval_Gate (scripted `--automated` approve, labelled as such)
> and the mock draft-PR adapter.

| Artefact | File |
|---|---|
| Sample RCA_Report (JSON) | [rca/{incident}.rca.json](rca/{incident}.rca.json) |
| Sample RCA_Report (Markdown) | [rca/{incident}.rca.md](rca/{incident}.rca.md) |
| Draft PR description | [pr/description.md](pr/description.md) |
| Draft PR patch and branch | [pr/fix.patch](pr/fix.patch), [pr/branch.txt](pr/branch.txt) |
| Run console (through the Approval_Gate) | [run/console.txt](run/console.txt) |
| Audit trail excerpt ({n_entries} entries in the full trail) | [audit/audit-trail-excerpt.jsonl](audit/audit-trail-excerpt.jsonl), [audit/audit-trail-summary.md](audit/audit-trail-summary.md) |
| Hash-chain verification (intact: {str(report["intact"]).lower()}, {report["entries_checked"]} entries) | [audit/verification-report.json](audit/verification-report.json), [audit/verification-report.txt](audit/verification-report.txt) |
| Latest evaluation results | [eval/{eval_stem}.md](eval/{eval_stem}.md), [eval/{eval_stem}.json](eval/{eval_stem}.json) |
| Screenshots and demo video | [screenshots/README.md](screenshots/README.md) |
"""


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--incident", default=DEFAULT_INCIDENT)
    ap.add_argument("--from-run", type=Path, help="Reuse an existing run directory instead of running.")
    ap.add_argument("--eval-stem", default=DEFAULT_EVAL, help="eval/results/<stem>.{json,md} to copy.")
    ap.add_argument("--out", type=Path, default=ROOT / "docs" / "samples")
    args = ap.parse_args()
    out = args.out.resolve()

    tmp = None
    if args.from_run:
        run_dir = args.from_run.resolve()
        console = None
    else:
        tmp = Path(tempfile.mkdtemp(prefix="i2f-demo-"))
        run_dir, console = fresh_run(args.incident, tmp)
    _RUNS_DIRS.append(run_dir.parent)
    try:
        run_id = run_dir.name
        for sub in ("rca", "pr", "run", "audit", "eval"):
            shutil.rmtree(out / sub, ignore_errors=True)  # regenerate, never mix runs

        entries, report = audit_artefacts(run_dir, out)
        rca = extract_rca(entries, run_id)
        _write(out / "rca" / f"{args.incident}.rca.json", json.dumps(rca, indent=2, ensure_ascii=False))
        _write(out / "rca" / f"{args.incident}.rca.md", render_markdown(rca))

        pr = run_dir / "pr"
        if not (pr / "description.md").is_file():
            sys.exit(f"run {run_id} opened no draft PR (expected for {args.incident})")
        for name in ("description.md", "fix.patch", "branch.txt"):
            _write(out / "pr" / name, (pr / name).read_text(encoding="utf-8"))
        if console is not None:
            _write(out / "run" / "console.txt", console)

        for ext in ("json", "md"):
            src = ROOT / "eval" / "results" / f"{args.eval_stem}.{ext}"
            _write(out / "eval" / src.name, src.read_text(encoding="utf-8"))

        _write(out / "screenshots" / "README.md", screenshots_readme())
        _write(out / "README.md", index_readme(args.incident, run_id, args.eval_stem, report, len(entries)))
    finally:
        if tmp is not None:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
