"""Unit tests for the hash-chained audit trail (Req 11.1-11.7).

All sample values are synthetic (example.com, 555-01xx, fake keys).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta, timezone
from itertools import count
from pathlib import Path

import pytest

from incident_to_fix.audit import (
    GENESIS_HASH,
    AuditError,
    AuditKind,
    AuditMaskingError,
    AuditTrail,
    CanonicalJsonError,
    canonical_json,
    compute_entry_hash,
    normalise,
    verify_chain,
    verify_file,
)
from incident_to_fix.masking import Masker, MaskingError

RUN = "run_20260115T101500Z_7f3a0c1d"


def _clock():
    base = datetime(2026, 1, 15, 10, 15, tzinfo=UTC)
    ticks = count()
    return lambda: base + timedelta(milliseconds=next(ticks))


@pytest.fixture
def trail(tmp_path: Path) -> AuditTrail:
    return AuditTrail(tmp_path / "runs", Masker(), clock=_clock(), env={})


def _fill(trail: AuditTrail, n: int = 4) -> list:
    return [
        trail.append(RUN, AuditKind.TOOL_CALL, "i2f-log-trace-analyst", {"tool": "get_logs", "i": i})
        for i in range(n)
    ]


# ---------------------------------------------------------------- canonical JSON


def test_canonical_json_sorts_keys_and_has_no_whitespace() -> None:
    assert canonical_json({"b": 1, "a": [True, None, "x"]}) == '{"a":[true,null,"x"],"b":1}'


def test_canonical_json_sorts_by_utf16_code_units() -> None:
    # U+1F600 (surrogate pair D83D..) sorts before U+FB01 in UTF-16, after it in code points.
    doc = {"\ufb01": 1, "\U0001f600": 2}
    assert canonical_json(doc) == '{"\U0001f600":2,"\ufb01":1}'


def test_canonical_json_rejects_floats_and_normalise_converts_them() -> None:
    with pytest.raises(CanonicalJsonError):
        canonical_json({"t": 0.1})
    assert normalise({"t": 0.1, "ts": datetime(2026, 1, 1, tzinfo=UTC)}) == {
        "t": "0.1",
        "ts": "2026-01-01T00:00:00.000000Z",
    }
    with pytest.raises(CanonicalJsonError):
        normalise({"t": float("nan")})


# ---------------------------------------------------------------- append and chain


def test_chain_links_from_genesis_with_contiguous_seq(trail: AuditTrail) -> None:
    entries = _fill(trail)
    assert [e.seq for e in entries] == [0, 1, 2, 3]
    assert entries[0].prev_hash == GENESIS_HASH
    for prev, cur in zip(entries, entries[1:]):
        assert cur.prev_hash == prev.entry_hash
    assert list(trail.entries(RUN)) == entries


def test_entries_are_utc(tmp_path: Path) -> None:
    cet = timezone(timedelta(hours=1))
    t = AuditTrail(tmp_path, Masker(), clock=lambda: datetime(2026, 1, 15, 11, 0, tzinfo=cet), env={})
    entry = t.append(RUN, "run_started", "orchestrator")
    assert entry.ts.utcoffset() == timedelta(0) and entry.ts.hour == 10
    raw = json.loads(t.path_for(RUN).read_text(encoding="utf-8"))
    assert raw["ts"] == "2026-01-15T10:00:00.000000Z"


def test_naive_clock_is_rejected(tmp_path: Path) -> None:
    t = AuditTrail(tmp_path, Masker(), clock=lambda: datetime(2026, 1, 15), env={})
    with pytest.raises(AuditError):
        t.append(RUN, "run_started", "orchestrator")


def test_file_lines_are_canonical_and_hash_matches(trail: AuditTrail) -> None:
    _fill(trail, 2)
    for line in trail.path_for(RUN).read_text(encoding="utf-8").splitlines():
        doc = json.loads(line)
        assert canonical_json(doc) == line
        assert compute_entry_hash(doc) == doc["entry_hash"]


def test_new_trail_instance_continues_the_chain(tmp_path: Path) -> None:
    t1 = AuditTrail(tmp_path, Masker(), clock=_clock(), env={})
    last = t1.append(RUN, "run_started", "orchestrator")
    t2 = AuditTrail(tmp_path, Masker(), clock=_clock(), env={})
    nxt = t2.append(RUN, "tool_call", "orchestrator", {"tool": "determine_scope"})
    assert (nxt.seq, nxt.prev_hash) == (1, last.entry_hash)
    assert t2.verify(RUN).intact


def test_floats_in_payload_are_stored_as_decimal_strings(trail: AuditTrail) -> None:
    entry = trail.append(RUN, "model_input", "orchestrator", {"temperature": 0.1, "max_tokens": 4096})
    assert entry.payload == {"temperature": "0.1", "max_tokens": 4096}


def test_no_update_or_delete_api() -> None:
    public = {n for n in dir(AuditTrail) if not n.startswith("_")}
    assert not public & {"update", "delete", "remove", "truncate", "rewrite", "set"}


def test_invalid_inputs_are_rejected(trail: AuditTrail) -> None:
    with pytest.raises(AuditError):
        trail.append("../escape", "run_started", "x")
    with pytest.raises(AuditError):
        trail.append(RUN, "not_a_kind", "x")
    with pytest.raises(AuditError):
        trail.append(RUN, "run_started", " ")
    with pytest.raises(AuditError):
        trail.append(RUN, "run_started", "x", {"blob": b"bytes"})


# ---------------------------------------------------------------- masking guard (Req 11.6)


def test_payload_and_actor_are_masked(trail: AuditTrail) -> None:
    entry = trail.append(
        RUN,
        AuditKind.APPROVAL_DECISION,
        "alice.moreau@example.com",
        {"comment": "call +1-202-555-0143", "customerName": "Tomas Varga", "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736"},
    )
    text = trail.path_for(RUN).read_text(encoding="utf-8")
    for secret in ("alice.moreau@example.com", "555-0143", "Tomas Varga"):
        assert secret not in text
    assert entry.actor == "<EMAIL_1>"
    assert entry.payload["trace_id"] == "4bf92f3577b34da6a3ce929d0e0e4736"


def test_mask_counts_with_credential_category_names_are_allowed(trail: AuditTrail) -> None:
    entry = trail.append(RUN, "mask_counts", "model-gateway", {"counts": {"API_KEY": 2, "PASSWORD": 1}})
    assert entry.payload == {"counts": {"API_KEY": 2, "PASSWORD": 1}}


def test_literal_credential_field_is_redacted_and_raises(trail: AuditTrail) -> None:
    with pytest.raises(AuditMaskingError) as info:
        # `sasToken` is a credential field for the leak guard but not a whole-value
        # masking field (`token`/`secret` are, since the hex-after-label fix), so the
        # literal survives masking and the guard must catch it.
        trail.append(RUN, "adapter_call", "x", {"sasToken": "opaque-value-not-detected"})
    assert info.value.entry is not None
    assert info.value.entry.payload["payload_redacted"] is True
    assert isinstance(info.value, MaskingError)  # so the run controller halts
    text = trail.path_for(RUN).read_text(encoding="utf-8")
    assert "opaque-value-not-detected" not in text
    assert trail.verify(RUN).intact


def test_vault_values_and_vault_key_never_written(tmp_path: Path) -> None:
    masker = Masker()
    # A value the vault holds (e.g. masked earlier from a known field) that free-text
    # detectors would not catch on their own.
    masker.vault.token_for("PERSON_NAME", "zyxqwerty")
    key = "RkFLRWtleUZBS0VrZXlGQUtFa2V5RkFLRWtleTAxMjM="
    t = AuditTrail(tmp_path, masker, clock=_clock(), env={"I2F_VAULT_KEY": key})
    with pytest.raises(AuditMaskingError):
        t.append(RUN, "tool_call", "x", {"note": "ref zyxqwerty seen"})
    # Either the masker's detectors or the leak guard must keep the vault key out.
    try:
        t.append(RUN, "tool_call", "x", {"note": f"k {key}"})
    except AuditMaskingError:
        pass
    text = t.path_for(RUN).read_text(encoding="utf-8")
    assert "zyxqwerty" not in text and key not in text


def test_masker_failure_writes_redacted_entry(tmp_path: Path) -> None:
    class _Boom:
        category = "EMAIL"

        def find(self, text: str):
            raise RuntimeError("boom")

    t = AuditTrail(tmp_path, Masker(detectors=[_Boom()]), clock=_clock(), env={})
    with pytest.raises(AuditMaskingError) as info:
        t.append(RUN, "model_input", "orchestrator", {"prompt": "alice.moreau@example.com"})
    assert info.value.entry.actor == "<REDACTED>"
    assert "alice" not in t.path_for(RUN).read_text(encoding="utf-8")


# ---------------------------------------------------------------- verification (Req 11.3-11.5)


def test_intact_chain_report(trail: AuditTrail) -> None:
    _fill(trail)
    report = trail.verify(RUN)
    assert report.intact and report.entries_checked == 4
    assert report.first_broken_seq is None and report.run_id == RUN


def test_empty_chain_is_intact() -> None:
    report = verify_chain([], run_id=RUN)
    assert report.intact and report.entries_checked == 0


def _rewrite_line(path: Path, index: int, mutate) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    doc = json.loads(lines[index])
    mutate(doc)
    lines[index] = json.dumps(doc)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


@pytest.mark.parametrize("index", [0, 2, 3])
def test_modified_payload_is_detected_at_that_entry(trail: AuditTrail, index: int) -> None:
    _fill(trail)
    _rewrite_line(trail.path_for(RUN), index, lambda d: d["payload"].update(i=99))
    report = trail.verify(RUN)
    assert not report.intact and report.first_broken_seq == index
    assert "entry_hash" in report.reason


def test_rehashed_modification_breaks_the_next_link(trail: AuditTrail) -> None:
    _fill(trail)

    def mutate(d):
        d["actor"] = "someone-else"
        d["entry_hash"] = compute_entry_hash(d)

    _rewrite_line(trail.path_for(RUN), 1, mutate)
    report = trail.verify(RUN)
    assert (report.intact, report.first_broken_seq) == (False, 2)


def test_deleted_middle_entry_is_detected(trail: AuditTrail) -> None:
    _fill(trail)
    path = trail.path_for(RUN)
    lines = path.read_text(encoding="utf-8").splitlines()
    del lines[1]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    report = verify_file(path, RUN)
    assert (report.intact, report.first_broken_seq) == (False, 1)


def test_garbage_line_is_reported_as_broken(trail: AuditTrail) -> None:
    _fill(trail, 2)
    path = trail.path_for(RUN)
    with path.open("a", encoding="utf-8") as fh:
        fh.write("not json\n")
    report = trail.verify(RUN)
    assert (report.intact, report.first_broken_seq) == (False, 2)


def test_in_memory_tamper_detected(trail: AuditTrail) -> None:
    entries = _fill(trail)
    entries[2] = entries[2].model_copy(update={"payload": {"tool": "x"}})
    report = verify_chain(entries)
    assert (report.intact, report.first_broken_seq) == (False, 2)


def test_append_refuses_partial_last_line(trail: AuditTrail, tmp_path: Path) -> None:
    _fill(trail, 1)
    with trail.path_for(RUN).open("a", encoding="utf-8") as fh:
        fh.write('{"seq": 1')
    fresh = AuditTrail(trail.runs_dir, Masker(), clock=_clock(), env={})
    with pytest.raises(AuditError):
        fresh.append(RUN, "tool_call", "x")


def test_verify_missing_trail_raises(trail: AuditTrail) -> None:
    with pytest.raises(AuditError):
        trail.verify("run_missing")


# ---------------------------------------------------------------- export (Req 11.7)


def test_export_jsonl_round_trips(trail: AuditTrail, tmp_path: Path) -> None:
    entries = _fill(trail, 3)
    out = trail.export_jsonl(RUN, tmp_path / "export" / "audit.jsonl")
    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    parsed = [json.loads(line) for line in lines]
    assert [p["seq"] for p in parsed] == [0, 1, 2]
    assert [p["entry_hash"] for p in parsed] == [e.entry_hash for e in entries]
    assert verify_file(out, RUN).intact


def test_export_refuses_to_overwrite_live_trail(trail: AuditTrail) -> None:
    _fill(trail, 1)
    with pytest.raises(AuditError):
        trail.export_jsonl(RUN, trail.path_for(RUN))
