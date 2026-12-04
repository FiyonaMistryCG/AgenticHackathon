"""Unit tests for incident_to_fix.analyzers.commits (task 6.9). Synthetic data only."""

from datetime import datetime, timedelta, timezone

import pytest

from incident_to_fix.analyzers.commits import (
    NO_CHANGES_REASON,
    FindingTerms,
    extract_terms,
    lookback_window,
    rank_change_sets,
    rank_commits,
    ranking_to_finding_set,
    score_change_set,
)
from incident_to_fix.config import ThresholdsConfig
from incident_to_fix.models import Commit, EvidenceItem, Finding, FindingSet

T0 = datetime(2026, 1, 15, 10, 0, tzinfo=timezone.utc)


def commit(cid, files=(), symbols=(), *, hours_ago=1, author="dev-alpha"):
    return Commit(
        commit_id=cid,
        author_alias=author,
        timestamp=T0 - timedelta(hours=hours_ago),
        message=f"change {cid}",
        changed_files=list(files),
        changed_symbols=list(symbols),
    )


TERMS = FindingTerms(
    files=frozenset({"OrderPlaced.cs"}),
    symbols=frozenset({"OrderConsumer.Handle"}),
    components=frozenset({"FulfilmentWorker"}),
)


# --------------------------------------------------------------------------- scoring


def test_score_weights_files_symbols_components():
    c = commit(
        "a1",
        files=["src/FulfilmentWorker/OrderPlaced.cs"],
        symbols=["SampleShop.FulfilmentWorker.OrderConsumer.Handle"],
    ).to_change_set()
    score, matched = score_change_set(c, TERMS)
    assert score == 3 + 2 + 1
    assert matched == sorted(["OrderPlaced.cs", "OrderConsumer.Handle", "FulfilmentWorker"])


def test_score_zero_without_overlap():
    c = commit("b2", files=["docs/readme.md"], symbols=["Docs.Build"]).to_change_set()
    assert score_change_set(c, TERMS) == (0, [])


# --------------------------------------------------------------------------- ranking


def test_ranking_order_overlap_then_timestamp_then_id():
    commits = [
        commit("c3", files=["src/FulfilmentWorker/Other.cs"], hours_ago=1),  # score 1
        commit("c2", files=["src/Shared.Contracts/OrderPlaced.cs"], hours_ago=5),  # 3
        commit("c1", files=["src/Shared.Contracts/OrderPlaced.cs"], hours_ago=2),  # 3, newer
        commit("c0", files=["src/Shared.Contracts/OrderPlaced.cs"], hours_ago=2),  # tie -> id
    ]
    ranking = rank_commits(commits, TERMS)
    assert [c.commit_id for c in ranking.candidates] == ["c0", "c1", "c2", "c3"]
    assert [c.rank for c in ranking.candidates] == [1, 2, 3, 4]
    assert ranking.empty_reason is None


def test_only_overlapping_commits_are_candidates():
    commits = [
        commit("hit", files=["src/Shared.Contracts/OrderPlaced.cs"]),
        commit("noise", files=["src/OrderService/Program.cs"], symbols=["Program.Main"]),
    ]
    ranking = rank_commits(commits, TERMS)
    assert [c.commit_id for c in ranking.candidates] == ["hit"]


def test_empty_reason_when_only_uncorrelated_commits():
    ranking = rank_commits([commit("noise", files=["README.md"])], TERMS)
    assert ranking.candidates == []
    assert ranking.empty_reason == NO_CHANGES_REASON == "no changes in look-back window"


def test_empty_reason_when_no_commits():
    assert rank_commits([], TERMS).empty_reason == NO_CHANGES_REASON


def test_default_limit_matches_config_max_candidates():
    commits = [commit(f"k{i}", files=["src/OrderPlaced.cs"], hours_ago=i + 1) for i in range(8)]
    assert len(rank_commits(commits, TERMS).candidates) == ThresholdsConfig().max_candidates == 5
    assert len(rank_commits(commits, TERMS, limit=2).candidates) == 2
    with pytest.raises(ValueError):
        rank_commits(commits, TERMS, limit=0)


def test_lookback_window_excludes_out_of_window_commits():
    since, until = lookback_window(T0, 7)
    assert since == T0 - timedelta(days=7) and until == T0
    commits = [
        commit("old", files=["src/OrderPlaced.cs"], hours_ago=24 * 8),
        commit("future", files=["src/OrderPlaced.cs"], hours_ago=-1),
        commit("in", files=["src/OrderPlaced.cs"], hours_ago=24),
    ]
    ranking = rank_commits(commits, TERMS, since=since, until=until)
    assert [c.commit_id for c in ranking.candidates] == ["in"]


def test_author_identity_does_not_affect_ranking_but_is_displayed():
    a = [
        commit("x1", files=["src/OrderPlaced.cs"], author="senior-dev"),
        commit("x2", files=["src/OrderPlaced.cs"], author="new-dev"),
    ]
    # Same code changes, different authors and a lopsided per-author frequency.
    b = [
        commit("x1", files=["src/OrderPlaced.cs"], author="someone"),
        commit("x2", files=["src/OrderPlaced.cs"], author="someone"),
    ]
    ra, rb = rank_commits(a, TERMS), rank_commits(b, TERMS)
    strip = lambda r: [c.model_copy(update={"author_alias": None}) for c in r.candidates]
    assert strip(ra) == strip(rb)
    assert {c.author_alias for c in ra.candidates} == {"senior-dev", "new-dev"}
    # The ranking core works on author-free change sets.
    assert rank_change_sets([c.to_change_set() for c in a], TERMS).candidates == strip(ra)


def test_input_order_does_not_change_ranking():
    commits = [commit(f"z{i}", files=["src/OrderPlaced.cs"], hours_ago=i % 3) for i in range(6)]
    assert rank_commits(commits, TERMS) == rank_commits(list(reversed(commits)), TERMS)


# --------------------------------------------------------------------------- terms


def _finding(category, data, excerpt="x"):
    return Finding(
        category=category,
        summary="s",
        evidence=[EvidenceItem(id="E1", source_type="log", source_id="log-1", excerpt=excerpt)],
        data=data,
    )


def test_extract_terms_from_telemetry_and_dlq_findings():
    frame = (
        "at SampleShop.FulfilmentWorker.DiscountCalculator.Apply(Order order) "
        r"in C:\build\src\FulfilmentWorker\DiscountCalculator.cs:line 42"
    )
    telemetry = _finding(
        "telemetry",
        {"component": "FulfilmentWorker/OrderConsumer", "operation": "ProcessOrder",
         "stack": [frame]},
    )
    dlq = _finding("dead_letter", {"entity": "orders"}, excerpt="body failed in OrderPlaced.cs")
    change = _finding("change", {"files": ["ignored.cs"]})
    terms = extract_terms([telemetry, FindingSet(category="dead_letter", findings=[dlq]), change])

    assert {"FulfilmentWorker", "OrderConsumer", "orders"} <= terms.components
    assert "ProcessOrder" in terms.symbols
    assert "SampleShop.FulfilmentWorker.DiscountCalculator.Apply" in terms.symbols
    assert "SampleShop.FulfilmentWorker.DiscountCalculator" in terms.symbols
    assert r"C:\build\src\FulfilmentWorker\DiscountCalculator.cs" in terms.files
    assert "OrderPlaced.cs" in terms.files
    assert "ignored.cs" not in terms.files

    culprit = commit(
        "cul", files=["sample-app/src/FulfilmentWorker/DiscountCalculator.cs"],
        symbols=["DiscountCalculator.Apply"],
    )
    ranking = rank_commits([culprit, commit("n", files=["README.md"])], terms)
    assert [c.commit_id for c in ranking.candidates] == ["cul"]


def test_extract_terms_empty():
    assert extract_terms([]).is_empty


# --------------------------------------------------------------------------- finding set


def test_ranking_to_finding_set_with_and_without_candidates():
    ranking = rank_commits([commit("h1", files=["src/OrderPlaced.cs"])], TERMS)
    fs = ranking_to_finding_set(ranking, {"h1": "- customerId\n+ customerRef"})
    assert fs.category == "change" and fs.empty_reason is None
    ev = fs.findings[0].evidence[0]
    assert (ev.source_type, ev.source_id, ev.excerpt) == ("commit", "h1", "- customerId\n+ customerRef")
    assert fs.findings[0].data["author_alias"] == "dev-alpha"

    empty = ranking_to_finding_set(rank_commits([], TERMS))
    assert empty.findings == [] and empty.empty_reason == NO_CHANGES_REASON
