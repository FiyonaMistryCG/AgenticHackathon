"""Pre-publish privacy and secret scan, ``i2f package scan`` (task 21.1, Req 13.5, 14.5).

Real-looking values are assembled at runtime from fragments so this file itself stays
clean for the kit's scan and for GitLab secret detection.
"""

from __future__ import annotations

import json
import random
import shutil
import string
from pathlib import Path

import pytest
from typer.testing import CliRunner

from incident_to_fix.cli import app
from incident_to_fix.dataset.sensitive import ALL_CATEGORIES, SyntheticValues
from incident_to_fix.packaging import default_scanners, validate_package
from incident_to_fix.packaging.scan import (
    ALLOWLIST_NAME,
    publishable_files,
    scan_package,
)

ROOT = Path(__file__).resolve().parents[1]
runner = CliRunner()
_RNG = random.Random(2026)


def _mixed(n: int) -> str:
    while True:
        s = "".join(_RNG.choice(string.ascii_letters + string.digits) for _ in range(n))
        if any(c.isupper() for c in s) and any(c.islower() for c in s) and any(c.isdigit() for c in s):
            return s


AWS_KEY = "AK" + "IA" + "".join(_RNG.choice(string.ascii_uppercase + string.digits) for _ in range(16))
GH_TOKEN = "gh" + "p_" + _mixed(36)
REAL_CONN = ("Endpoint=sb://" + "acme-prod" + ".servicebus.windows.net/;SharedAccessKeyName="
             "RootManageSharedAccessKey;SharedAccessKey=" + _mixed(43) + "=")
PRIVATE_KEY = "-----BEGIN " + "RSA PRIVATE KEY-----"
HIGH_ENTROPY = _mixed(40)
REAL_EMAIL = "jane.smith" + "@" + "gmail.com"
CORP_EMAIL = "first.last" + "@" + "capgemini.com"
REAL_SSN = "123" + "-45-" + "6789"
REAL_IP = "52.174." + "18.9"
WIN_PATH = "C:" + "\\Users\\" + "jsmith" + "\\repo\\file.txt"
ONEDRIVE = "OneDrive" + " - " + "Acme Corp" + "\\Desktop"

SEEDED = {
    "aws": f"aws_key = {AWS_KEY}",
    "github": f"token: {GH_TOKEN}",
    "conn": f"conn = \"{REAL_CONN}\"",
    "pem": PRIVATE_KEY,
    "entropy": f"value {HIGH_ENTROPY} end",
    "email": f"contact {REAL_EMAIL}",
    "corp": f"owner {CORP_EMAIL}",
    "ssn": f"ssn {REAL_SSN}",
    "ip": f"server at {REAL_IP}",
    "winpath": f"see {WIN_PATH}",
    "onedrive": f"cd {ONEDRIVE}",
}
EXPECTED_CATEGORY = {
    "aws": "secret_token", "github": "secret_token", "conn": "connection_string",
    "pem": "private_key", "entropy": "high_entropy", "email": "email",
    "corp": "corporate_email", "ssn": "national_id", "ip": "ip_address",
    "winpath": "local_path", "onedrive": "local_path",
}


@pytest.fixture()
def pkg(tmp_path: Path) -> Path:
    root = tmp_path / "pkg"
    (root / ".apm" / "agents").mkdir(parents=True)
    (root / ".apm" / "agents" / "a.agent.md").write_text("# agent\nclean text\n", encoding="utf-8")
    (root / "README.md").write_text("# readme\n", encoding="utf-8")
    return root


def _cats(report) -> set[str]:
    return {f.category for f in report.findings if f.level == "error"}


# --------------------------------------------------------------------------- detection


@pytest.mark.parametrize("key", sorted(SEEDED))
def test_seeded_real_looking_values_are_reported_with_line(pkg: Path, key: str) -> None:
    (pkg / "src.txt").write_text(f"header\n{SEEDED[key]}\n", encoding="utf-8")
    report = scan_package(pkg)
    assert not report.ok
    hits = [f for f in report.findings if f.path == "src.txt"]
    assert hits and all(f.line == 2 for f in hits), [f.render() for f in hits]
    assert EXPECTED_CATEGORY[key] in {f.category for f in hits}


def test_eval_result_stems_are_not_high_entropy(pkg: Path) -> None:
    # README models table and demo evidence link eval/results/<timestamp>-<model>.md
    (pkg / "links.md").write_text(
        "[r](eval/results/20261202T125447Z-scripted-demo-v1.md)\n"
        "`20260115T100000Z-gpt-4o-2.json`\n", encoding="utf-8")
    assert not [f for f in scan_package(pkg).findings if f.path == "links.md"]


def test_cli_redacts_values_and_exits_non_zero(pkg: Path) -> None:
    (pkg / "leak.md").write_text("\n".join(SEEDED.values()) + "\n", encoding="utf-8")
    res = runner.invoke(app, ["package", "scan", "--root", str(pkg)])
    assert res.exit_code == 1
    assert "leak.md:1: secret_token" in res.output
    assert "value redacted" in res.output
    for secret in (AWS_KEY, GH_TOKEN, HIGH_ENTROPY, REAL_EMAIL, REAL_SSN, REAL_IP, "jsmith",
                   "Acme Corp", REAL_CONN.split("SharedAccessKey=")[-1]):
        assert secret not in res.output
    data = json.loads(runner.invoke(app, ["package", "scan", "--root", str(pkg), "--json"]).output)
    assert data["ok"] is False and all(secret not in json.dumps(data) for secret in (AWS_KEY, GH_TOKEN))


def test_fictional_values_in_reserved_ranges_pass(pkg: Path) -> None:
    values = SyntheticValues(random.Random(7))
    lines = []
    # API_KEY is excluded: a random 40-char key can only be shown synthetic by its label
    # (see test_labelled_dataset_values_pass and the next test).
    for cat in ALL_CATEGORIES:
        if cat == "API_KEY":
            continue
        for _ in range(10):
            lines.append(f"{cat.lower()}: {values.make(cat)}")
    lines += [
        "client 203.0.113.7 and 2001:db8::1 and 127.0.0.1",
        "call +1 415-555-0142",
        "nino QQ 12 34 56 C, ssn 666-12-3456",
        "mrn: SYN-004211",
        "Server=db.example.com;User ID=app;Password=<from-key-vault>;",
        "url https://<namespace>.servicebus.windows.net and https://sampleshop.servicebus.windows.net",
        "path C:\\Users\\<you>\\repo and /home/runner/work and OneDrive - <Company>",
        "mail ops@example.org or alerts@sampleshop.invalid",
        '"contentHash": "' + _mixed(86) + '==",',
        "trace 4bf92f3577b34da6a3ce929d0e0e4736 sha 9fceb02d0ae598e95dc970b74767f19372d61af8",
        "Section 3.2.2.3 and assembly 1.0.0.0",
    ]
    (pkg / "fixtures.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    report = scan_package(pkg)
    assert report.ok, [f.render() for f in report.findings]


def test_labelled_dataset_values_pass(pkg: Path) -> None:
    values = SyntheticValues(random.Random(3))
    key = values.api_key()
    (pkg / "dataset" / "labels").mkdir(parents=True)
    (pkg / "dataset" / "labels" / "sensitive.jsonl").write_text(
        json.dumps({"category": "API_KEY", "value": key}) + "\n", encoding="utf-8")
    (pkg / "dataset" / "logs.jsonl").write_text(json.dumps({"msg": f"key {key}"}) + "\n",
                                                encoding="utf-8")
    assert scan_package(pkg).ok


def test_unlabelled_random_key_is_reported(pkg: Path) -> None:
    (pkg / "cfg.txt").write_text(f"api_key: {SyntheticValues(random.Random(4)).api_key()}\n",
                                 encoding="utf-8")
    assert _cats(scan_package(pkg)) == {"api_key"}


# --------------------------------------------------------------------------- path checks


def test_ground_truth_inside_apm_is_reported_by_path_and_content(pkg: Path) -> None:
    gt = pkg / "dataset" / "ground_truth" / "INC-001"
    gt.mkdir(parents=True)
    truth = json.dumps({"incident_id": "INC-001", "category": "config", "culprit": "a" * 40})
    (gt / "truth.json").write_text(truth, encoding="utf-8")
    (pkg / "dataset" / "ground_truth" / "INC-001" / "x.md").write_text("ok\n", encoding="utf-8")
    assert scan_package(pkg).ok  # ground truth outside .apm/ is fine
    (pkg / ".apm" / "skills" / "s" / "ground_truth").mkdir(parents=True)
    (pkg / ".apm" / "skills" / "s" / "ground_truth" / "t.json").write_text("{}", encoding="utf-8")
    (pkg / ".apm" / "skills" / "s" / "copy.json").write_text(truth, encoding="utf-8")
    leaks = [f for f in scan_package(pkg).findings if f.category == "ground_truth_leak"]
    assert {f.path for f in leaks} == {".apm/skills/s/ground_truth/t.json", ".apm/skills/s/copy.json"}


def test_runs_vault_and_env_files_are_reported_and_not_allowlistable(pkg: Path) -> None:
    (pkg / "runs" / "r1").mkdir(parents=True)
    (pkg / "runs" / "r1" / "audit.jsonl").write_text("{}\n", encoding="utf-8")
    (pkg / "masking.vault").write_text("x", encoding="utf-8")
    (pkg / ".env").write_text("X=1\n", encoding="utf-8")
    (pkg / ALLOWLIST_NAME).write_text(
        "allow:\n  - path: runs/r1/audit.jsonl\n    categories: [run_artifact]\n"
        "    reason: trying to hide a run output\n", encoding="utf-8")
    report = scan_package(pkg)
    cats = _cats(report)
    assert {"run_artifact", "vault_file", "secret_file", "allowlist_invalid"} <= cats


def test_env_template_with_placeholders_is_allowed_but_populated_env_is_flagged(pkg: Path) -> None:
    (pkg / ".env.example").write_text(
        "# Model\nI2F_MODEL_ENDPOINT=\nI2F_MODEL_API_KEY=\nGITHUB_TOKEN=<your-token>\n"
        "AZURE_DEVOPS_PAT=${AZURE_DEVOPS_PAT}\nI2F_VAULT_KEY=  # base64, 32 bytes\n"
        "I2F_AZURE_OPENAI_API_VERSION=2024-10-21\n", encoding="utf-8")
    report = scan_package(pkg)
    assert report.ok, [f.render() for f in report.findings]

    (pkg / ".env").write_text("I2F_MODEL_API_KEY=\n", encoding="utf-8")  # even empty
    assert [f.path for f in scan_package(pkg).errors] == [".env"]


def test_populated_env_template_is_flagged_without_printing_the_value(pkg: Path) -> None:
    value = "abc" + "123"  # short and low-entropy: only the template rule catches it
    (pkg / ".env.example").write_text(
        f"I2F_HOME=\nI2F_MODEL_API_KEY={value}\nexport GITHUB_TOKEN=\"{value}\"\n", encoding="utf-8")
    report = scan_package(pkg)
    hits = [f for f in report.errors if f.path == ".env.example"]
    assert [(f.line, f.category) for f in hits] == [(2, "secret_file"), (3, "secret_file")]
    assert all(value not in f.render() for f in hits)


def test_shipped_env_example_is_publishable_and_lists_every_variable() -> None:
    import re

    from incident_to_fix.packaging.scan import _GitIgnore

    gi = _GitIgnore((ROOT / ".gitignore").read_text(encoding="utf-8"))
    assert gi.ignored(".env") and gi.ignored(".env.local") and not gi.ignored(".env.example")
    example = ROOT / ".env.example"
    assert scan_package(ROOT, files=[".env.example"]).ok
    declared = set(re.findall(r"(?m)^([A-Z][A-Z0-9_]*)=", example.read_text(encoding="utf-8")))
    used = {"GITHUB_TOKEN", "GITHUB_API_URL", "AZURE_DEVOPS_PAT", "I2F_MODEL_ENDPOINT", "NUGET_PACKAGES"}
    for base in (ROOT / "src", ROOT / ".apm"):
        for p in base.rglob("*.py"):
            used |= set(re.findall(r"\bI2F_[A-Z][A-Z0-9_]*\b", p.read_text(encoding="utf-8")))
    assert used <= declared, sorted(used - declared)


def test_gitignore_is_respected_without_git(pkg: Path) -> None:
    (pkg / ".gitignore").write_text("runs/\n*.vault\nlocal/\n", encoding="utf-8")
    (pkg / "runs").mkdir()
    (pkg / "runs" / "a.json").write_text(SEEDED["aws"], encoding="utf-8")
    (pkg / "local").mkdir()
    (pkg / "local" / "notes.txt").write_text(SEEDED["github"], encoding="utf-8")
    (pkg / "k.vault").write_text("x", encoding="utf-8")
    files = publishable_files(pkg)
    assert "runs/a.json" not in files and "local/notes.txt" not in files and "k.vault" not in files
    assert scan_package(pkg).ok


def test_build_and_tool_directories_are_skipped(pkg: Path) -> None:
    for d in (".venv/lib", "src/App/bin/Debug", "src/App/obj", ".git", "x/__pycache__"):
        (pkg / d).mkdir(parents=True)
        (pkg / d / "f.txt").write_text(SEEDED["aws"], encoding="utf-8")
    assert scan_package(pkg).ok


# --------------------------------------------------------------------------- allow-list


def test_allowlist_suppresses_listed_category_only(pkg: Path) -> None:
    (pkg / "tests").mkdir()
    (pkg / "tests" / "t.py").write_text(f"{SEEDED['email']}\n{SEEDED['aws']}\n", encoding="utf-8")
    (pkg / ALLOWLIST_NAME).write_text(
        "version: 1\nallow:\n  - path: tests/t.py\n    categories: [email]\n"
        "    reason: invented webmail address for a negative test\n", encoding="utf-8")
    report = scan_package(pkg)
    assert [f.category for f in report.suppressed] == ["email"]
    assert _cats(report) == {"secret_token"}


@pytest.mark.parametrize("entry", [
    "  - path: '**'\n    categories: [email]\n    reason: everything is synthetic here\n",
    "  - path: tests/t.py\n    categories: []\n    reason: no categories given at all\n",
    "  - path: tests/t.py\n    categories: [email]\n",
    "  - path: tests/t.py\n    categories: [whatever]\n    reason: unknown category name\n",
])
def test_invalid_allowlist_entries_are_rejected(pkg: Path, entry: str) -> None:
    (pkg / ALLOWLIST_NAME).write_text("allow:\n" + entry, encoding="utf-8")
    report = scan_package(pkg)
    assert "allowlist_invalid" in _cats(report)


def test_unused_allowlist_entry_is_a_warning(pkg: Path) -> None:
    (pkg / ALLOWLIST_NAME).write_text(
        "allow:\n  - path: tests/gone.py\n    categories: [email]\n"
        "    reason: fixture that was since removed\n", encoding="utf-8")
    report = scan_package(pkg)
    assert report.ok and [f.category for f in report.warnings] == ["allowlist_unused"]


# --------------------------------------------------------------------------- integration


def test_validate_runs_the_scan(pkg: Path) -> None:
    shutil.copy2(ROOT / "apm.yml", pkg / "apm.yml")
    (pkg / "notes.md").write_text(SEEDED["github"] + "\n", encoding="utf-8")
    report = validate_package(pkg, scanners=default_scanners())
    scan = [i for i in report.issues if i.code.startswith("scan_")]
    assert scan and scan[0].path == "notes.md:1" and GH_TOKEN not in scan[0].message


def test_shipped_repository_scans_clean() -> None:
    report = scan_package(ROOT)
    assert report.files_scanned > 100
    assert report.ok, "\n".join(f.render() for f in report.errors)
