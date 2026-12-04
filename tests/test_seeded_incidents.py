"""Structural checks for the seeded incidents and their ground truth (task 11.2).

These tests need no .NET SDK. They check that every incident's culprit and reference
patches are well formed, apply (independently and as one linear history) to the
sample app, stay inside the affected components, and agree with truth.json and
scenario.json. Build/test verification of the patches is covered separately by the
``requires_dotnet`` integration tests.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from incident_to_fix.fix import PathScope, derive_repro_filter, parse_patch, split_patch
from incident_to_fix.rca.playbook import PlaybookLoader

ROOT = Path(__file__).resolve().parents[1]
SAMPLE_APP = ROOT / "sample-app"
GROUND_TRUTH = ROOT / "dataset" / "ground_truth"
INCIDENTS = ["INC-001", "INC-002", "INC-003", "INC-004", "INC-005"]
SENSITIVE_CATEGORIES = {
    "PERSON_NAME", "EMAIL", "PHONE", "POSTAL_ADDRESS", "DATE_OF_BIRTH", "NATIONAL_ID",
    "MRN", "IP_ADDRESS", "CONNECTION_STRING", "API_KEY", "BEARER_TOKEN", "PASSWORD",
}
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@")
_FRAME_FILE = re.compile(r" in /app/(?P<path>[^:]+):line (?P<line>\d+)$")


def _truth(incident: str) -> dict:
    return json.loads((GROUND_TRUTH / incident / "truth.json").read_text("utf-8"))


def _scenario(incident: str) -> dict:
    return json.loads((GROUND_TRUTH / incident / "scenario.json").read_text("utf-8"))


def _patch(incident: str, name: str) -> str:
    return (GROUND_TRUTH / incident / name).read_text("utf-8")


def test_manifest_lists_every_incident_directory() -> None:
    manifest = json.loads((GROUND_TRUTH / "manifest.json").read_text("utf-8"))
    dirs = sorted(p.name for p in GROUND_TRUTH.iterdir() if p.is_dir())
    assert manifest["incidents"] == INCIDENTS == dirs


def test_at_least_five_incidents_across_four_known_categories() -> None:
    categories = {_truth(i)["failure_category"] for i in INCIDENTS}
    assert len(INCIDENTS) >= 5 and len(categories) >= 4
    assert categories <= PlaybookLoader.base().category_ids - {"unknown"}


@pytest.mark.parametrize("incident", INCIDENTS)
def test_truth_is_complete_and_matches_patches(incident: str) -> None:
    truth = _truth(incident)
    assert truth["incident_id"] == incident
    for key in ("failure_category", "root_cause", "affected_components", "culprit",
                "reference_fix", "acceptance_tests", "scenario", "service"):
        assert truth[key], key
    assert "commit_id" in truth["culprit"]  # filled in by the dataset generator

    culprit_files = sorted({p for f in parse_patch(_patch(incident, "culprit.patch")) for p in f.paths})
    assert culprit_files == sorted(truth["culprit"]["changed_files"])

    tests, code = split_patch(_patch(incident, "reference.patch"))
    test_paths = [p for f in tests for p in f.paths]
    assert sorted(test_paths) == sorted(truth["reference_fix"]["test_files"])
    assert sorted(p for f in code for p in f.paths) == sorted(truth["reference_fix"]["code_files"])
    assert derive_repro_filter(test_paths) == truth["reference_fix"]["repro_filter"]


@pytest.mark.parametrize("incident", INCIDENTS)
def test_reference_patch_is_within_affected_components(incident: str) -> None:
    scope = PathScope.from_file(SAMPLE_APP / "components.yaml")
    result = scope.check(_patch(incident, "reference.patch"), _truth(incident)["affected_components"])
    assert result.allowed, result.reason


@pytest.mark.parametrize("incident", INCIDENTS)
@pytest.mark.parametrize("name", ["culprit.patch", "reference.patch"])
def test_patches_use_lf_and_hunks_end_with_context(incident: str, name: str) -> None:
    raw = (GROUND_TRUTH / incident / name).read_bytes()
    assert b"\r" not in raw
    lines = raw.decode("utf-8").splitlines()
    hunks: list[tuple[str, str]] = []  # (header, last body line)
    header: str | None = None
    for i, line in enumerate(lines):
        starts_file = line.startswith("diff --git")
        if (_HUNK.match(line) or starts_file) and header is not None:
            hunks.append((header, lines[i - 1]))
            header = None
        if _HUNK.match(line):
            header = line
    if header is not None:
        hunks.append((header, lines[-1]))
    assert hunks
    for head, end in hunks:
        # Hunks end with unchanged context, except new files (@@ -0,0 ...) and
        # single-line files such as the golden contract sample (@@ -1 +1 @@).
        whole_file = head.startswith(("@@ -0,0 ", "@@ -1 +1 @@"))
        assert end.startswith(" ") or whole_file, f"{head} ... {end}"


@pytest.mark.parametrize("incident", INCIDENTS)
def test_acceptance_tests_exist_and_match_filter(incident: str) -> None:
    acc = _truth(incident)["acceptance_tests"]
    files = [GROUND_TRUTH / incident / acc["dir"] / f for f in acc["files"]]
    assert files and all(f.is_file() for f in files)
    assert acc["filter"] == derive_repro_filter(acc["files"])
    for f in files:
        assert f.stem.startswith("Inc" + incident[-3:])  # e.g. Inc001AcceptanceTests
        assert (SAMPLE_APP / acc["target_dir"] / f.parent.name).is_dir()


@pytest.mark.parametrize("incident", INCIDENTS)
def test_scenario_is_consistent_with_truth(incident: str) -> None:
    truth, scenario = _truth(incident), _scenario(incident)
    assert scenario["incident_id"] == incident
    assert scenario["failure_category"] == truth["failure_category"]
    t = scenario["timeline"]
    assert t["culprit_committed_at"] < t["onset_at"] < t["alert_at"]
    inc = scenario["incident"]
    assert inc["source_format"] in {"alert_json", "ticket_markdown"}
    assert inc["service"] and inc["description"]
    # The incident description reports symptoms only; it must not give away the culprit.
    assert truth["culprit"]["subject"] not in inc["description"]
    symptoms = scenario["symptoms"]
    assert symptoms["logs"] and symptoms["spans"]
    assert any(s["status"] == "ERROR" for s in symptoms["spans"])
    for log in symptoms["logs"]:
        for frame in log.get("stack", []):
            m = _FRAME_FILE.search(frame)
            if m:
                src = SAMPLE_APP / m["path"]
                assert src.is_file(), frame


def test_sensitive_templates_cover_every_category() -> None:
    seen: set[str] = set()
    for incident in INCIDENTS:
        for tmpl in _scenario(incident).get("sensitive_data_templates", []):
            seen.update(re.findall(r"\{([A-Z_]+)\}", tmpl.get("message", "")))
            if "category" in tmpl:
                seen.add(tmpl["category"])
    assert SENSITIVE_CATEGORIES <= seen


def _copy_sample_app(dest: Path) -> Path:
    ignore = shutil.ignore_patterns("bin", "obj", "telemetry", "TestResults", ".vs")
    shutil.copytree(SAMPLE_APP, dest, ignore=ignore)
    return dest


def _git_apply(cwd: Path, patch: Path, *, check: bool = False) -> subprocess.CompletedProcess:
    args = ["git", "-c", "core.autocrlf=false", "apply", "--whitespace=nowarn"]
    if check:
        args.append("--check")
    return subprocess.run([*args, str(patch)], cwd=cwd, capture_output=True, text=True)


needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


@needs_git
@pytest.mark.parametrize("incident", INCIDENTS)
def test_patches_apply_independently_on_baseline(incident: str, tmp_path: Path) -> None:
    work = _copy_sample_app(tmp_path / "app")
    culprit = GROUND_TRUTH / incident / "culprit.patch"
    reference = GROUND_TRUTH / incident / "reference.patch"
    applied = _git_apply(work, culprit)
    assert applied.returncode == 0, applied.stderr
    checked = _git_apply(work, reference, check=True)
    assert checked.returncode == 0, checked.stderr


@needs_git
def test_patches_apply_as_one_linear_history(tmp_path: Path) -> None:
    work = _copy_sample_app(tmp_path / "app")
    for incident in INCIDENTS:
        for name in ("culprit.patch", "reference.patch"):
            applied = _git_apply(work, GROUND_TRUTH / incident / name)
            assert applied.returncode == 0, f"{incident}/{name}: {applied.stderr}"
