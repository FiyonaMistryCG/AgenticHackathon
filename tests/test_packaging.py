"""Package validation, post-install verification and installer scripts (task 15.6).

Requirements 1.1-1.11.
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from incident_to_fix.cli import app
from incident_to_fix.packaging import (
    Issue,
    VerifyInstallError,
    declared_artifacts,
    validate_package,
    verify_install,
)
from incident_to_fix.packaging.manifest import load_catalog

ROOT = Path(__file__).resolve().parents[1]
PKG_NAME = "incident-to-fix"


# --------------------------------------------------------------------------- fixtures


@pytest.fixture()
def pkg(tmp_path: Path) -> Path:
    """A copy of the shipped package (manifest, .apm/, README, LICENSE)."""
    root = tmp_path / "pkg"
    root.mkdir()
    for name in ("apm.yml", "catalog.yml", "README.md", "LICENSE"):
        shutil.copy2(ROOT / name, root / name)
    shutil.copytree(ROOT / ".apm", root / ".apm",
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    return root


def _edit_yaml(path: Path, fn) -> None:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    fn(data)
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


def edit_manifest(root: Path, fn) -> None:
    _edit_yaml(root / "apm.yml", fn)


def edit_catalog(root: Path, fn) -> None:
    _edit_yaml(root / "catalog.yml", fn)


def codes(report) -> set[str]:
    return {i.code for i in report.errors}


# --------------------------------------------------------------------------- validate


def test_shipped_package_is_valid() -> None:
    report = validate_package(ROOT)
    assert report.errors == [], [i.render() for i in report.errors]
    assert report.ok
    # Only the known publish-time placeholders remain as warnings.
    assert {i.code for i in report.warnings} <= {"placeholder"}


def test_strict_mode_fails_on_placeholders() -> None:
    report = validate_package(ROOT, strict=True)
    assert any(i.code == "placeholder" for i in report.warnings)
    assert not report.ok


def test_every_missing_artifact_path_is_reported(pkg: Path) -> None:
    gone = [".apm/agents/i2f-fix-drafter.agent.md", ".apm/prompts/i2f-approve.prompt.md",
            ".apm/hooks/scripts/i2f_mask_hook.py"]
    for rel in gone:
        (pkg / rel).unlink()
    report = validate_package(pkg)
    assert not report.ok
    assert sorted(report.missing_paths) == sorted(gone)


def test_missing_readme_and_license_are_reported(pkg: Path) -> None:
    (pkg / "README.md").unlink()
    (pkg / "LICENSE").unlink()
    report = validate_package(pkg)
    assert {"README.md", "LICENSE"} <= set(report.missing_paths)


def test_unlisted_primitive_is_an_error(pkg: Path) -> None:
    (pkg / ".apm/prompts/i2f-extra.prompt.md").write_text("---\ndescription: x\n---\nx\n",
                                                         encoding="utf-8")
    report = validate_package(pkg)
    assert any(i.code == "unlisted_primitive" and i.path == ".apm/prompts/i2f-extra.prompt.md"
               for i in report.errors)


def test_skill_name_must_equal_folder(pkg: Path) -> None:
    skill = pkg / ".apm/skills/rca-triage/SKILL.md"
    skill.write_text(skill.read_text(encoding="utf-8").replace("name: rca-triage",
                                                               "name: rca-other", 1),
                     encoding="utf-8")
    assert "skill_name" in codes(validate_package(pkg))


def test_stray_file_is_a_warning(pkg: Path) -> None:
    (pkg / ".apm/skills/.gitkeep").write_text("", encoding="utf-8")
    report = validate_package(pkg)
    assert report.ok
    assert any(i.code == "stray_file" and i.path == ".apm/skills/.gitkeep"
               for i in report.warnings)


def test_capgemini_catalog_fields_are_enforced(pkg: Path) -> None:
    def mutate(d):
        d["capability"] = "Something else"
        d["industry"] = {"applicability": "Retail", "optional": []}
        del d["runtime-dependencies"]
    edit_catalog(pkg, mutate)
    edit_manifest(pkg, lambda d: d.update(version="1.0"))
    found = codes(validate_package(pkg))
    assert {"capability", "industry", "missing_field", "invalid_version"} <= found


def test_shipped_warnings_are_exactly_the_owner_placeholders() -> None:
    report = validate_package(ROOT)
    assert sorted(i.message.split(" still has")[0] for i in report.warnings) == [
        "author", "catalog.yml:owner.contact", "catalog.yml:owner.team"]


def test_missing_catalog_is_an_error(pkg: Path) -> None:
    (pkg / "catalog.yml").unlink()
    report = validate_package(pkg)
    assert not report.ok and "catalog" in codes(report)


def test_legacy_extension_block_in_manifest_is_an_error(pkg: Path) -> None:
    edit_manifest(pkg, lambda d: d.update({"x-capgemini": {"capability": "x"}}))
    assert "manifest_extension" in codes(validate_package(pkg))


def test_new_skill_or_hook_must_be_listed_in_catalog(pkg: Path) -> None:
    edit_catalog(pkg, lambda d: (d["artifacts"]["skills"].remove(
        ".apm/skills/change-correlation/SKILL.md"), d["artifacts"]["hooks"].remove(
        ".apm/hooks/i2f-audit-log.json")))
    unlisted = {i.path for i in validate_package(pkg).errors if i.code == "unlisted_primitive"}
    assert unlisted == {".apm/skills/change-correlation/SKILL.md",
                        ".apm/hooks/i2f-audit-log.json"}


def test_mcp_server_list_must_match_dependencies(pkg: Path) -> None:
    edit_catalog(pkg, lambda d: d["artifacts"]["mcp-servers"].append("ghost"))
    report = validate_package(pkg)
    assert "dependencies.mcp/ghost" in report.missing_paths


def test_path_escaping_package_is_rejected(pkg: Path) -> None:
    edit_catalog(pkg, lambda d: d["artifacts"]["agents"].append("../outside.agent.md"))
    assert "invalid_path" in codes(validate_package(pkg))


def test_unparseable_manifest_fails(pkg: Path) -> None:
    (pkg / "apm.yml").write_text("name: [unclosed\n", encoding="utf-8")
    report = validate_package(pkg)
    assert not report.ok and "manifest" in codes(report)


def test_scanner_seam_merges_issues(pkg: Path) -> None:
    seen: list[Path] = []

    def scanner(root: Path):
        seen.append(root)
        return [Issue("error", "secret", "fake finding", "x.txt")]

    report = validate_package(pkg, scanners=[scanner])
    assert seen == [pkg]
    assert "secret" in codes(report) and not report.ok


# --------------------------------------------------------------------------- verify-install


def deploy(ws: Path, pkg_root: Path, target: str) -> None:
    """Simulate what `apm install` writes for one target (per the APM targets matrix)."""
    catalog = load_catalog(pkg_root / "catalog.yml")

    def put(rel: str, text: str = "x\n") -> None:
        p = ws / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    claude_cmds: list[str] = []
    for art in declared_artifacts(catalog):
        n = art.name
        if art.kind == "agents":
            put({"copilot": f".github/agents/{n}.agent.md", "claude": f".claude/agents/{n}.md",
                 "kiro": f".kiro/agents/{n}.md"}[target])
        elif art.kind == "skills":
            put({"copilot": f".agents/skills/{n}/SKILL.md", "claude": f".claude/skills/{n}/SKILL.md",
                 "kiro": f".kiro/skills/{n}/SKILL.md"}[target])
        elif art.kind == "prompts":
            put({"copilot": f".github/prompts/{n}.prompt.md", "claude": f".claude/commands/{n}.md",
                 "kiro": f".kiro/prompts/{n}.md"}[target])
        elif art.kind == "instructions":
            if target == "claude":
                body = (pkg_root / art.path).read_text(encoding="utf-8").split("---", 2)[2]
                put("AGENTS.md", body)
            else:
                put({"copilot": f".github/instructions/{n}.instructions.md",
                     "kiro": f".kiro/steering/{n}.md"}[target])
        elif art.kind == "hooks" and art.path.endswith(".json"):
            source = (pkg_root / art.path).read_text(encoding="utf-8")
            if target == "copilot":
                put(f".github/hooks/{PKG_NAME}-{n}.json", source)
            elif target == "claude":
                # Claude merges every hook file into one settings.json.
                scripts = sorted(set(re.findall(r"scripts/([\w.]+\.py)", source)))
                claude_cmds.extend(f"python .claude/hooks/scripts/{s}" for s in scripts)
                put(".claude/settings.json", json.dumps(
                    {"hooks": {"UserPromptSubmit": [{"hooks": [
                        {"type": "command", "command": c} for c in claude_cmds]}]}}))
            else:
                scripts = sorted(set(re.findall(r"scripts/([\w.]+\.py)", source)))
                put(f".kiro/hooks/{n}-prompt.json", json.dumps(
                    {"commands": [f"python ../scripts/{s}" for s in scripts]}))
        elif art.kind == "hooks":
            root = {"copilot": ".github/hooks", "claude": ".claude/hooks",
                    "kiro": ".kiro/hooks"}[target]
            put(f"{root}/scripts/{Path(art.path).name}")
        elif art.kind == "mcp-servers":
            put({"copilot": ".mcp.json", "claude": ".mcp.json",
                 "kiro": ".kiro/settings/mcp.json"}[target],
                json.dumps({"mcpServers": {n: {"command": "uv"}}}))


@pytest.mark.parametrize("target", ["copilot", "claude", "kiro"])
def test_full_deploy_verifies_successfully(tmp_path: Path, pkg: Path, target: str) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    deploy(ws, pkg, target)
    result = verify_install(pkg / "apm.yml", ws, [target])
    assert result.success, result.render()
    assert result.render().startswith("SUCCESS")
    assert result.checked == len(declared_artifacts(load_catalog(pkg / "catalog.yml")))


def test_missing_artifacts_reported_with_name_and_path(tmp_path: Path, pkg: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    deploy(ws, pkg, "kiro")
    (ws / ".kiro/agents/i2f-orchestrator.md").unlink()
    (ws / ".kiro/prompts/i2f-triage.md").unlink()
    result = verify_install(pkg / "apm.yml", ws, ["kiro"])
    assert not result.success
    assert {(m.name, m.path) for m in result.missing} == {
        ("i2f-orchestrator", ".kiro/agents/i2f-orchestrator.md"),
        ("i2f-triage", ".kiro/prompts/i2f-triage.md"),
    }
    text = result.render()
    assert text.startswith("FAILED")
    assert "i2f-orchestrator  .kiro/agents/i2f-orchestrator.md" in text


def test_each_target_is_checked_independently(tmp_path: Path, pkg: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    deploy(ws, pkg, "copilot")
    (ws / ".claude").mkdir()  # claude detected but nothing deployed there
    result = verify_install(pkg / "apm.yml", ws)
    assert result.targets == ["copilot", "claude"]
    assert result.missing and {m.target for m in result.missing} == {"claude"}


def test_hook_without_script_is_unavailable(tmp_path: Path, pkg: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    deploy(ws, pkg, "claude")
    (ws / ".claude/hooks/scripts/i2f_mask_hook.py").unlink()
    result = verify_install(pkg / "apm.yml", ws, ["claude"])
    assert [m.name for m in result.missing] == ["i2f_mask_hook.py"]


def test_no_target_detected_fails(tmp_path: Path, pkg: Path) -> None:
    result = verify_install(pkg / "apm.yml", tmp_path)
    assert not result.success and result.reason
    assert result.render().startswith("FAILED")


def test_unknown_target_and_missing_manifest_raise(tmp_path: Path, pkg: Path) -> None:
    with pytest.raises(VerifyInstallError):
        verify_install(pkg / "apm.yml", tmp_path, ["notepad"])
    with pytest.raises(VerifyInstallError):
        verify_install(tmp_path / "nope.yml", tmp_path, ["kiro"])


# --------------------------------------------------------------------------- CLI


runner = CliRunner()


def test_cli_validate_and_json(pkg: Path) -> None:
    res = runner.invoke(app, ["package", "validate", "--root", str(pkg)])
    assert res.exit_code == 0, res.output
    assert "VALID" in res.output
    (pkg / ".apm/agents/i2f-fix-drafter.agent.md").unlink()
    res = runner.invoke(app, ["package", "validate", "--root", str(pkg), "--json"])
    assert res.exit_code == 1
    data = json.loads(res.output)
    assert any(e["path"] == ".apm/agents/i2f-fix-drafter.agent.md" for e in data["errors"])


def test_cli_verify_install(tmp_path: Path, pkg: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    args = ["verify-install", "--manifest", str(pkg / "apm.yml"), "--workspace", str(ws),
            "--target", "kiro"]
    res = runner.invoke(app, args)
    assert res.exit_code == 1 and "FAILED" in res.output
    assert "i2f-orchestrator  .kiro/agents/i2f-orchestrator.md" in res.output
    deploy(ws, pkg, "kiro")
    res = runner.invoke(app, args)
    assert res.exit_code == 0 and res.output.startswith("SUCCESS"), res.output
    res = runner.invoke(app, args[:-1] + ["bogus"])
    assert res.exit_code == 2 and "FAILED" in res.output


# --------------------------------------------------------------------------- installer scripts


@pytest.mark.parametrize("name", ["install.ps1", "install.sh"])
def test_installer_scripts_run_apm_then_verify_without_secrets(name: str) -> None:
    text = (ROOT / name).read_text(encoding="utf-8")
    assert "install" in text and "verify-install" in text
    assert text.index("apm") < text.index("verify-install")
    assert not re.search(
        r"(?i)(sharedaccesskey|password\s*=|bearer\s+[a-z0-9]|ghp_[a-z0-9]|api[_-]?key\s*=)", text)
    # Paths handed to apm/uv are passed as quoted or array-splatted values, never bare.
    if name == "install.sh":
        assert '--manifest "$MANIFEST" --workspace "$WORKSPACE"' in text
    else:
        assert "& uv @verifyArgs" in text and "& apm @apmArgs" in text
