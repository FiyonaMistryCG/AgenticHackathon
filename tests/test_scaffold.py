"""Smoke tests for the repository scaffold (task 1.1)."""

import importlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

SUBPACKAGES = [
    "masking", "audit", "rca", "adapters", "analyzers", "run",
    "policy", "fix", "model", "dataset", "eval", "packaging",
]


@pytest.mark.parametrize("name", SUBPACKAGES)
def test_subpackage_importable(name: str) -> None:
    importlib.import_module(f"incident_to_fix.{name}")


def test_layout_directories_exist() -> None:
    for rel in [
        ".apm/agents", ".apm/skills", ".apm/prompts", ".apm/instructions", ".apm/hooks",
        "sample-app", "dataset", "eval/results", "tests/strategies",
    ]:
        assert (ROOT / rel).is_dir(), rel
    assert (ROOT / "apm.yml").is_file()


def test_gitignore_excludes_runs_and_vault() -> None:
    text = (ROOT / ".gitignore").read_text(encoding="utf-8")
    assert "runs/" in text
    assert "vault" in text


def test_markers_registered(pytestconfig: pytest.Config) -> None:
    markers = " ".join(pytestconfig.getini("markers"))
    for m in ("integration", "requires_dotnet", "requires_network_sandbox"):
        assert m in markers
