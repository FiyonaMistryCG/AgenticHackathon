"""Smoke tests for apm.yml and catalog.yml (task 15.5, Requirements 1.1, 1.4, 1.5, 1.6).

apm.yml is the minimal APM manifest; the Capgemini catalog metadata (capability,
industry, owner, artifact list, runtime dependencies) lives in catalog.yml at the
package root. Full package validation belongs to `i2f package validate` (task 15.6);
these tests only check that both files parse, carry the required metadata, and that
every declared path exists.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "apm.yml"
CATALOG = ROOT / "catalog.yml"
SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")

SKILLS = ("rca-triage", "otel-log-trace-analysis", "servicebus-dlq-inspection",
          "change-correlation", "sensitive-data-masking", "dotnet-fix-verification")
HOOKS = ("i2f-masking", "i2f-approval-gate", "i2f-audit-log")
HOOK_SCRIPTS = ("i2f_mask_hook.py", "i2f_approval_gate.py", "i2f_audit_log.py",
                "_i2f_hook_common.py")


@pytest.fixture(scope="module")
def manifest() -> dict:
    data = yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


@pytest.fixture(scope="module")
def catalog() -> dict:
    data = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _declared_paths(catalog: dict) -> list[str]:
    artifacts = catalog["artifacts"]
    return [p for kind, paths in artifacts.items() if kind != "mcp-servers" for p in paths]


def test_core_fields(manifest: dict) -> None:
    for key in ("name", "version", "description", "author", "license"):
        assert manifest.get(key), f"missing {key}"
    assert manifest["name"] == "incident-to-fix"
    assert SEMVER.match(str(manifest["version"]))
    assert manifest["includes"] == "auto"
    assert (ROOT / "LICENSE").is_file()


def test_manifest_is_minimal(manifest: dict) -> None:
    # Same shape as a minimal APM producer manifest; catalog data lives in catalog.yml.
    assert set(manifest) == {"name", "version", "description", "author", "license",
                             "includes", "dependencies"}
    assert set(manifest["dependencies"]) == {"apm", "mcp"}
    assert manifest["dependencies"]["apm"] == []


def test_catalog_is_outside_the_packed_tree() -> None:
    assert CATALOG.is_file()
    assert not list((ROOT / ".apm").rglob("catalog.yml"))


def test_capability_and_industry(catalog: dict) -> None:
    assert catalog["capability"] == "ER&D Software Engineering"
    assert catalog["industry"]["applicability"] == "Transversal"
    assert any("Life Sciences" in o for o in catalog["industry"]["optional"])
    assert catalog["runtime-dependencies"]
    assert set(catalog["environment"]) == {"I2F_HOME", "I2F_CONFIG"}


def test_mcp_server_registration(manifest: dict, catalog: dict) -> None:
    servers = {s["name"]: s for s in manifest["dependencies"]["mcp"]}
    srv = servers["i2f-tools"]
    assert srv["transport"] == "stdio"
    assert srv["registry"] is False
    assert srv["args"][-3:] == ["python", "-m", "incident_to_fix.mcp_server"] or \
        srv["args"][-2:] == ["-m", "incident_to_fix.mcp_server"]
    # Env values must be ${VAR} references, never literals.
    for value in srv.get("env", {}).values():
        assert re.fullmatch(r"\$\{[A-Z_][A-Z0-9_]*\}", value)
    assert "i2f-tools" in catalog["artifacts"]["mcp-servers"]


def test_declares_required_artifact_kinds(catalog: dict) -> None:
    artifacts = catalog["artifacts"]
    assert len(artifacts["agents"]) == 5
    names = {Path(p).name for p in artifacts["agents"]}
    assert names == {
        "i2f-orchestrator.agent.md",
        "i2f-log-trace-analyst.agent.md",
        "i2f-dlq-inspector.agent.md",
        "i2f-change-correlator.agent.md",
        "i2f-fix-drafter.agent.md",
    }
    assert sorted(artifacts["skills"]) == sorted(f".apm/skills/{s}/SKILL.md" for s in SKILLS)
    assert len(artifacts["prompts"]) == 7
    assert artifacts["instructions"] == [".apm/instructions/i2f-untrusted-data.instructions.md"]
    expected_hooks = {f".apm/hooks/{h}.json" for h in HOOKS}
    expected_hooks |= {f".apm/hooks/scripts/{s}" for s in HOOK_SCRIPTS}
    assert set(artifacts["hooks"]) == expected_hooks


def test_every_declared_path_exists(catalog: dict) -> None:
    missing = [p for p in _declared_paths(catalog) if not (ROOT / p).is_file()]
    assert missing == []


def test_owner_placeholders_remain_for_the_team(catalog: dict, manifest: dict) -> None:
    assert catalog["owner"] == {"team": "<team-name>", "contact": "<team-contact-email>"}
    assert manifest["author"] == "<team-name>"


@pytest.mark.parametrize("path", [MANIFEST, CATALOG], ids=["apm.yml", "catalog.yml"])
def test_no_literal_secrets(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert not re.search(r"(?i)(sharedaccesskey|password\s*[:=]|bearer\s+[a-z0-9])", text)
