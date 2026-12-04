#!/usr/bin/env python3
"""Incident-to-Fix engine launcher bundled with the rca-triage skill.

Runs the deterministic core copied next to this file (``incident_to_fix/``, written by
``scripts/sync_apm.py`` in the kit repo), so a catalog-only ``apm install`` needs no
separate checkout, no ``I2F_HOME`` and no MCP server.

Usage (JSON to stdout, diagnostics to stderr)::

    python i2f_engine.py mask [FILE|-] [--rules PATH]
    python i2f_engine.py telemetry --logs LOGS.jsonl [--traces TRACES.jsonl]
    python i2f_engine.py dlq --messages DLQ.jsonl [--traces TRACES.jsonl] [--contract SCHEMA.json]
    python i2f_engine.py git-commits --repo PATH --since ISO --until ISO
    python i2f_engine.py rank-commits --findings F.json [F2.json ...] --commits COMMITS.jsonl [--limit 5]
    python i2f_engine.py validate-rca REPORT.json [--artefacts ARTEFACTS.json] [--extension EXT.yaml]
    python i2f_engine.py render-rca REPORT.json
    python i2f_engine.py verify-audit AUDIT.jsonl
    python i2f_engine.py version

Every subcommand also accepts ``--rules PATH`` (custom masking rules; default
``./i2f.masking.yaml`` if present). Everything printed that can carry artefact content
is masked with the bundled masker first; error messages never echo unmasked input.

Exit codes: 0 ok; 1 invalid input / validation failed / broken audit chain;
2 masking failure (fail closed, nothing printed); 3 missing Python dependency.

Requires Python 3.11+. ``mask`` needs only the standard library (plus PyYAML when a
rules file exists); all other subcommands need ``requirements.txt`` next to this file.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True  # keep the deployed skill folder free of __pycache__
sys.path.insert(0, str(HERE))

EXIT_OK, EXIT_FAIL, EXIT_MASK, EXIT_DEPS = 0, 1, 2, 3
DEFAULT_RULES = "./i2f.masking.yaml"
_RECORD_SEP, _FIELD_SEP = "\x1e", "\x1f"


class _Fail(Exception):
    """A content-free (or to-be-masked) user-facing error with an exit code."""

    def __init__(self, message: str, code: int = EXIT_FAIL) -> None:
        super().__init__(message)
        self.code = code


# --------------------------------------------------------------------------- masking


def _masker(rules: str | None):
    try:
        from incident_to_fix.masking import MaskingError, build_masker
    except ImportError as exc:  # Python < 3.11 (StrEnum) or a broken bundle
        raise _Fail(f"masking engine unavailable ({type(exc).__name__}); needs Python 3.11+",
                    EXIT_MASK) from None
    try:
        return build_masker(SimpleNamespace(custom_rules=rules or DEFAULT_RULES))
    except MaskingError as exc:  # content-free by contract
        raise _Fail(f"masking failed (fail closed): {exc}", EXIT_MASK) from None


def _mask_record(masker, obj: Any) -> Any:
    from incident_to_fix.masking import MaskingError

    try:
        return masker.mask_record(obj).masked
    except MaskingError as exc:
        raise _Fail(f"masking failed (fail closed): {exc}", EXIT_MASK) from None


def _mask_text(masker, text: str) -> str:
    from incident_to_fix.masking import MaskingError

    try:
        return masker.mask_text(text).text
    except MaskingError as exc:
        raise _Fail(f"masking failed (fail closed): {exc}", EXIT_MASK) from None


def _emit_json(masker, obj: Any) -> None:
    sys.stdout.write(json.dumps(_mask_record(masker, obj), indent=2, ensure_ascii=False) + "\n")


# --------------------------------------------------------------------------- input


def _need_deps() -> None:
    missing = []
    for module, package in (("pydantic", "pydantic"), ("jsonschema", "jsonschema"),
                            ("yaml", "pyyaml")):
        try:
            __import__(module)
        except ImportError:
            missing.append(package)
    if missing:
        raise _Fail(
            f"missing Python package(s): {', '.join(missing)}; install with: "
            f"python -m pip install -r \"{HERE / 'requirements.txt'}\"",
            EXIT_DEPS,
        )


def _read_text(path: str) -> str:
    try:
        data = sys.stdin.buffer.read() if path == "-" else Path(path).read_bytes()
    except OSError as exc:
        raise _Fail(f"cannot read {path}: {exc.strerror}") from None
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise _Fail(f"{path} is not UTF-8 text") from None


def _read_json(path: str) -> Any:
    try:
        return json.loads(_read_text(path))
    except json.JSONDecodeError as exc:
        raise _Fail(f"{path} is not valid JSON (line {exc.lineno})") from None


def _validation_summary(exc: Exception) -> str:
    errors = getattr(exc, "errors", None)
    if not callable(errors):
        return type(exc).__name__
    parts = []
    for err in errors(include_input=False, include_url=False)[:5]:
        loc = ".".join(str(p) for p in err.get("loc", ())) or "<root>"
        parts.append(f"{loc}: {err.get('msg', 'invalid')}")
    return "; ".join(parts)


def _read_jsonl(path: str, model) -> list:
    from pydantic import ValidationError

    out = []
    for n, line in enumerate(_read_text(path).splitlines(), start=1):
        if not line.strip():
            continue
        try:
            out.append(model.model_validate(json.loads(line)))
        except json.JSONDecodeError:
            raise _Fail(f"{path} line {n}: not valid JSON") from None
        except ValidationError as exc:
            raise _Fail(f"{path} line {n}: invalid {model.__name__} ({_validation_summary(exc)})") from None
    return out


def _parse_ts(value: str, name: str) -> datetime:
    try:
        ts = datetime.fromisoformat(value.strip())
    except ValueError:
        raise _Fail(f"--{name} is not an ISO-8601 timestamp") from None
    return ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts.astimezone(UTC)


# --------------------------------------------------------------------------- subcommands


def cmd_mask(args) -> int:
    masker = _masker(args.rules)
    text = _read_text(args.file)
    from incident_to_fix.masking import MaskingError

    counts: dict[str, int] = {}

    def add(c: dict[str, int]) -> None:
        for k, v in c.items():
            counts[k] = counts.get(k, 0) + v

    try:
        lines = [ln for ln in text.splitlines() if ln.strip()]
        records = None
        try:  # field-aware masking for JSON Lines and JSON documents
            records, jsonl = [json.loads(ln) for ln in lines], True
        except json.JSONDecodeError:
            try:
                records, jsonl = [json.loads(text)], False
            except json.JSONDecodeError:
                records = None
        if records is not None and records and all(isinstance(r, (dict, list)) for r in records):
            masked = []
            for r in records:
                res = masker.mask_record(r)
                add(res.counts)
                masked.append(res.masked)
            if jsonl:
                out = "".join(json.dumps(m, ensure_ascii=False) + "\n" for m in masked)
            else:
                out = json.dumps(masked[0], indent=2, ensure_ascii=False) + "\n"
        else:
            res = masker.mask_text(text)
            add(res.counts)
            out = res.text
    except MaskingError as exc:
        raise _Fail(f"masking failed (fail closed): {exc}", EXIT_MASK) from None
    sys.stdout.write(out)
    sys.stderr.write(json.dumps({"counts": dict(sorted(counts.items())),
                                 "total": sum(counts.values())}) + "\n")
    return EXIT_OK


def cmd_telemetry(args) -> int:
    _need_deps()
    masker = _masker(args.rules)
    from incident_to_fix.analyzers.telemetry import analyze_telemetry
    from incident_to_fix.models import LogEntry, Span

    logs = _read_jsonl(args.logs, LogEntry)
    spans = _read_jsonl(args.traces, Span) if args.traces else []
    _emit_json(masker, analyze_telemetry(logs, spans).model_dump(mode="json"))
    return EXIT_OK


def cmd_dlq(args) -> int:
    _need_deps()
    masker = _masker(args.rules)
    from incident_to_fix.analyzers.deadletter import analyze_dead_letters
    from incident_to_fix.models import DlqMessage, Span

    messages = _read_jsonl(args.messages, DlqMessage)  # read-only: the file is never written
    spans = _read_jsonl(args.traces, Span) if args.traces else []
    contract = _read_json(args.contract) if args.contract else None
    if contract is not None:
        from jsonschema import Draft202012Validator
        from jsonschema.exceptions import SchemaError

        if not isinstance(contract, dict):
            raise _Fail(f"{args.contract} must be a JSON Schema object")
        try:
            Draft202012Validator.check_schema(contract)
        except SchemaError:
            raise _Fail(f"{args.contract} is not a valid JSON Schema") from None
    _emit_json(masker, analyze_dead_letters(messages, spans, contract).model_dump(mode="json"))
    return EXIT_OK


def _git(repo: Path, *args: str) -> str:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"}
    argv = ["git", "-c", "core.autocrlf=false", "-c", "core.quotepath=off", "-C", str(repo), *args]
    try:
        proc = subprocess.run(argv, capture_output=True, env=env, timeout=120, check=False)  # noqa: S603
    except FileNotFoundError:
        raise _Fail("git executable not found") from None
    except subprocess.TimeoutExpired:
        raise _Fail("git log timed out") from None
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or ["no output"]
        raise _Fail(f"git {args[0]} failed: {detail[0]}")
    return proc.stdout.decode("utf-8", "replace")


def cmd_git_commits(args) -> int:
    _need_deps()
    masker = _masker(args.rules)
    import re

    from incident_to_fix.adapters.mock import _symbols_from_diff
    from incident_to_fix.models import Commit

    repo = Path(args.repo)
    if not repo.is_dir():
        raise _Fail("--repo is not a directory")
    since, until = _parse_ts(args.since, "since"), _parse_ts(args.until, "until")
    if since > until:
        raise _Fail("--since must not be after --until")
    out = _git(
        repo, "log", "--no-color", "--no-ext-diff", "--no-renames", "-p", "-U0",
        f"--since={since.isoformat()}", f"--until={until.isoformat()}",
        f"--format={_RECORD_SEP}%H{_FIELD_SEP}%an{_FIELD_SEP}%cI{_FIELD_SEP}%s",
    )
    commits: list[Commit] = []
    for record in out.split(_RECORD_SEP):
        if not record.strip():
            continue
        header, _, patch = record.partition("\n")
        sha, author, ts_raw, subject = (header.split(_FIELD_SEP) + ["", "", "", ""])[:4]
        if not sha:
            continue
        ts = datetime.fromisoformat(ts_raw).astimezone(UTC)
        if not since <= ts <= until:
            continue
        files: set[str] = set()
        for line in patch.splitlines():
            m = re.match(r"^diff --git a/(.+?) b/(.+)$", line)
            if m:
                files.update({m.group(1), m.group(2)})
        commits.append(Commit(
            commit_id=sha, author_alias=author, timestamp=ts, message=subject,
            changed_files=sorted(files), changed_symbols=_symbols_from_diff(patch),
        ))
    commits.sort(key=lambda c: (c.timestamp, c.commit_id))
    for c in commits:
        masked = _mask_record(masker, c.model_dump(mode="json"))
        sys.stdout.write(json.dumps(masked, ensure_ascii=False) + "\n")
    return EXIT_OK


def _load_findings(path: str) -> list:
    from pydantic import ValidationError

    from incident_to_fix.models import Finding, FindingSet

    doc = _read_json(path)
    items = doc if isinstance(doc, list) else [doc]
    out = []
    for i, item in enumerate(items):
        try:
            if isinstance(item, dict) and "findings" in item:
                out.append(FindingSet.model_validate(item))
            else:
                out.append(Finding.model_validate(item))
        except ValidationError as exc:
            raise _Fail(f"{path} item {i}: not a FindingSet or Finding "
                        f"({_validation_summary(exc)})") from None
    return out


def cmd_rank_commits(args) -> int:
    _need_deps()
    masker = _masker(args.rules)
    from incident_to_fix.analyzers.commits import extract_terms, rank_commits
    from incident_to_fix.models import Commit

    if args.limit < 1:
        raise _Fail("--limit must be at least 1")
    findings = [f for path in args.findings for f in _load_findings(path)]
    commits = _read_jsonl(args.commits, Commit)
    ranking = rank_commits(commits, extract_terms(findings), limit=args.limit)
    _emit_json(masker, ranking.model_dump(mode="json"))
    return EXIT_OK


class _IdIndex:
    """Evidence resolver over a plain ARTEFACTS.json id index (same rules as ArtefactIndex)."""

    KEYS = ("log", "span", "dlq_message", "commit")

    def __init__(self, doc: Any, path: str) -> None:
        if not isinstance(doc, dict) or set(doc) - set(self.KEYS):
            raise _Fail(f"{path} must be an object with keys among {list(self.KEYS)}")
        self.ids: dict[str, set[str]] = {}
        for key in self.KEYS:
            values = doc.get(key, [])
            if not isinstance(values, list) or not all(isinstance(v, str) and v for v in values):
                raise _Fail(f"{path}: '{key}' must be a list of non-empty strings")
            self.ids[key] = {v.lower() for v in values} if key == "commit" else set(values)

    def resolves(self, source_type: str, source_id: str) -> bool:
        from incident_to_fix.rca.evidence import MIN_COMMIT_PREFIX

        if not isinstance(source_id, str) or not source_id or source_type not in self.ids:
            return False
        if source_type != "commit":
            return source_id in self.ids[source_type]
        sid = source_id.lower()
        if sid in self.ids["commit"]:
            return True
        if len(sid) < MIN_COMMIT_PREFIX:
            return False
        return sum(1 for c in self.ids["commit"] if c.startswith(sid)) == 1


class _Unchecked:
    def resolves(self, source_type: str, source_id: str) -> bool:
        return True


def cmd_validate_rca(args) -> int:
    _need_deps()
    masker = _masker(args.rules)
    from incident_to_fix.config import ConfigError
    from incident_to_fix.rca.playbook import PlaybookLoader
    from incident_to_fix.rca.validator import RcaValidator

    doc = _read_json(args.report)
    if args.artefacts:
        resolver, resolution = _IdIndex(_read_json(args.artefacts), args.artefacts), "checked"
    else:
        resolver, resolution = _Unchecked(), "unchecked"
    try:
        categories = PlaybookLoader().load(args.extension) if args.extension else None
    except ConfigError as exc:  # PlaybookError: schema/IO problems, content-free paths
        raise _Fail(str(exc)) from None
    errors = [e.model_dump() for e in RcaValidator(resolver, categories).validate(doc)]
    result: dict[str, Any] = {"valid": not errors, "errors": errors,
                              "evidence_resolution": resolution}
    if resolution == "unchecked":
        result["warnings"] = ["evidence resolution unchecked: pass --artefacts ARTEFACTS.json "
                              "to verify every evidence item points at a real artefact"]
    _emit_json(masker, result)
    return EXIT_OK if not errors else EXIT_FAIL


def cmd_render_rca(args) -> int:
    _need_deps()
    masker = _masker(args.rules)
    from incident_to_fix.rca.render import render_markdown

    doc = _read_json(args.report)
    if not isinstance(doc, dict):
        raise _Fail(f"{args.report} must contain a JSON object")
    sys.stdout.write(_mask_text(masker, render_markdown(doc)))
    return EXIT_OK


def cmd_verify_audit(args) -> int:
    _need_deps()
    masker = _masker(args.rules)
    from incident_to_fix.audit.verify import verify_file

    path = Path(args.audit)
    if not path.is_file():
        raise _Fail(f"audit file not found: {args.audit}")
    run_id = ""
    try:
        with path.open("rb") as fh:
            for raw in fh:
                if raw.strip():
                    first = json.loads(raw.decode("utf-8"))
                    run_id = str(first.get("run_id") or "") if isinstance(first, dict) else ""
                    break
    except (UnicodeDecodeError, json.JSONDecodeError):
        run_id = ""  # verify_file reports line 1 as broken
    report = verify_file(path, run_id or "unknown")
    _emit_json(masker, report.model_dump(mode="json"))
    return EXIT_OK if report.intact else EXIT_FAIL


def cmd_version(args) -> int:
    import incident_to_fix

    sys.stdout.write(json.dumps({
        "engine": "i2f_engine",
        "version": getattr(incident_to_fix, "__version__", "unknown"),
        "engine_path": str(Path(incident_to_fix.__file__).resolve().parent),
        "python": sys.version.split()[0],
    }, indent=2) + "\n")
    return EXIT_OK


# --------------------------------------------------------------------------- CLI


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # usage errors: exit 1, no input echoed
        self.print_usage(sys.stderr)
        sys.stderr.write(f"i2f_engine: {message}\n")
        raise SystemExit(EXIT_FAIL)


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(prog="i2f_engine.py", description="Incident-to-Fix bundled engine")
    sub = p.add_subparsers(dest="command", required=True, parser_class=_Parser)

    def add(name: str, fn, help_: str) -> argparse.ArgumentParser:
        sp = sub.add_parser(name, help=help_)
        sp.add_argument("--rules", help="custom masking rules YAML (default ./i2f.masking.yaml if present)")
        sp.set_defaults(fn=fn)
        return sp

    sp = add("mask", cmd_mask, "mask a file or stdin; counts JSON on stderr")
    sp.add_argument("file", nargs="?", default="-")
    sp = add("telemetry", cmd_telemetry, "telemetry FindingSet from logs (+ traces)")
    sp.add_argument("--logs", required=True)
    sp.add_argument("--traces")
    sp = add("dlq", cmd_dlq, "dead_letter FindingSet from peeked DLQ messages (read-only)")
    sp.add_argument("--messages", required=True)
    sp.add_argument("--traces")
    sp.add_argument("--contract")
    sp = add("git-commits", cmd_git_commits, "commits JSONL from local git log")
    sp.add_argument("--repo", required=True)
    sp.add_argument("--since", required=True)
    sp.add_argument("--until", required=True)
    sp = add("rank-commits", cmd_rank_commits, "author-blind overlap ranking of commits")
    sp.add_argument("--findings", required=True, nargs="+")
    sp.add_argument("--commits", required=True)
    sp.add_argument("--limit", type=int, default=5)
    sp = add("validate-rca", cmd_validate_rca, "validate an RCA_Report JSON")
    sp.add_argument("report")
    sp.add_argument("--artefacts")
    sp.add_argument("--extension")
    sp = add("render-rca", cmd_render_rca, "render an RCA_Report as Markdown")
    sp.add_argument("report")
    sp = add("verify-audit", cmd_verify_audit, "verify an audit trail hash chain")
    sp.add_argument("audit")
    add("version", cmd_version, "engine version and location")
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # Windows consoles/pipes default to cp1252
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except _Fail as exc:
        message = str(exc)
        if exc.code not in (EXIT_MASK, EXIT_DEPS):
            try:  # error text may quote paths or values: mask before printing
                message = _masker(getattr(args, "rules", None)).mask_text(message).text
            except Exception:  # noqa: BLE001 - cannot mask: print nothing specific
                message = "invalid input (details withheld: masking unavailable)"
        sys.stderr.write(f"i2f_engine: {message}\n")
        return exc.code
    except Exception as exc:  # noqa: BLE001 - never echo content from tracebacks
        sys.stderr.write(f"i2f_engine: internal error ({type(exc).__name__})\n")
        return EXIT_FAIL


if __name__ == "__main__":
    raise SystemExit(main())
