"""Unit tests for the masking engine (task 2.1, Req 8.1-8.6, 8.10).

All sample values are synthetic and drawn from reserved/fictional ranges
(example.com, 555-01xx, RFC 5737 / RFC 3849 IPs, invalid-prefix national IDs).
"""

from __future__ import annotations

import base64
import os
import pickle

import pytest

from incident_to_fix.config import MaskingConfig
from incident_to_fix.masking import (
    AllowList,
    EncryptedFileVault,
    Masker,
    MaskingError,
    RegexDetector,
    SensitiveCategory as C,
    Vault,
    build_masker,
    create_vault,
    load_custom_rules,
    parse_custom_rules,
)

# One synthetic example per built-in category: (category, text, sensitive value).
CATEGORY_SAMPLES = [
    (C.PERSON_NAME, "Order placed by Alice Moreau today", "Alice Moreau"),
    (C.PERSON_NAME, "customerName: Priya Banerjee", "Priya Banerjee"),
    (C.EMAIL, "notify alice.moreau@example.com now", "alice.moreau@example.com"),
    (C.PHONE, "call +1-202-555-0143 back", "+1-202-555-0143"),
    (C.PHONE, "call (202) 555-0178 back", "(202) 555-0178"),
    (C.POSTAL_ADDRESS, "ship to 42 Elm Street, Springfield, IL 62701 asap", "42 Elm Street, Springfield, IL 62701"),
    (C.DATE_OF_BIRTH, "patient dob: 1990-04-12 verified", "1990-04-12"),
    (C.NATIONAL_ID, "ssn 000-12-3456 on file", "000-12-3456"),
    (C.NATIONAL_ID, "nino QQ 12 34 56 C on file", "QQ 12 34 56 C"),
    (C.MRN, "record MRN: MRN00123456 loaded", "MRN00123456"),
    (C.IP_ADDRESS, "client 203.0.113.7 rejected", "203.0.113.7"),
    (C.IP_ADDRESS, "client 2001:db8::1 rejected", "2001:db8::1"),
    (
        C.CONNECTION_STRING,
        "conn Endpoint=sb://sampleshop-test.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey=FAKEfake0123456789= end",
        "SharedAccessKey=FAKEfake0123456789=",
    ),
    (C.API_KEY, "api_key=sk-FAKE0000000000000000000000 used", "sk-FAKE0000000000000000000000"),
    (C.API_KEY, "token FAKEkeyAbC123dEf456GhI789jKl012MnO345 seen", "FAKEkeyAbC123dEf456GhI789jKl012MnO345"),
    (
        C.BEARER_TOKEN,
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJl",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJl",
    ),
    (C.PASSWORD, "login password=Synthetic!Pass1 failed", "Synthetic!Pass1"),
]

PROTECTED_TEXT = (
    "trace 4bf92f3577b34da6a3ce929d0e0e4736 span 00f067aa0ba902b7 "
    "traceparent 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01 "
    "corr 3f2504e0-4f89-11d3-9a0c-0305e82c3301 commit 9c1e2b4\n"
    "System.NullReferenceException: Object reference not set\n"
    "   at SampleShop.OrderService.DiscountCalculator.Apply(Order order) in "
    "C:\\src\\OrderService\\DiscountCalculator.cs:line 42"
)


@pytest.fixture
def masker() -> Masker:
    return Masker()


# --------------------------------------------------------------------------- detection


@pytest.mark.parametrize(("category", "text", "value"), CATEGORY_SAMPLES)
def test_each_builtin_category_is_masked(masker: Masker, category: C, text: str, value: str) -> None:
    result = masker.mask_text(text)
    assert value not in result.text
    assert result.counts.get(category, 0) >= 1
    assert f"<{category}_1>" in result.text
    assert masker.scan(result.text) == []


def test_every_glossary_category_has_a_detector(masker: Masker) -> None:
    assert {d.category for d in masker.detectors} == {c.value for c in C}


def test_key_names_stay_readable(masker: Masker) -> None:
    assert masker.mask_text("password=Synthetic!Pass1").text == "password=<PASSWORD_1>"


def test_protected_identifiers_are_preserved(masker: Masker) -> None:
    result = masker.mask_text(PROTECTED_TEXT)
    assert result.text == PROTECTED_TEXT
    assert result.counts == {}


def test_protected_region_cannot_hide_a_larger_sensitive_value(masker: Masker) -> None:
    # "a1b2c3d4" looks like a short git SHA but is the local part of an email.
    result = masker.mask_text("contact a1b2c3d4@example.com")
    assert "a1b2c3d4@example.com" not in result.text
    assert result.counts == {"EMAIL": 1}


def test_non_sensitive_numbers_and_timestamps_untouched(masker: Masker) -> None:
    text = "at 2026-01-15T09:58:02Z elapsed 1234 ms, retries 3, port 8080"
    assert masker.mask_text(text).text == text


def test_overlap_prefers_longest_match(masker: Masker) -> None:
    # The connection string contains a Password= pair; the longer match wins.
    text = "Server=db.example.com;User ID=app;Password=FakePass01;"
    result = masker.mask_text(text)
    assert result.counts == {"CONNECTION_STRING": 1}


def test_span_repr_does_not_leak_value(masker: Masker) -> None:
    (span,) = masker.scan("mail alice.moreau@example.com")
    assert "alice" not in repr(span)
    assert span.value == "alice.moreau@example.com"


# --------------------------------------------------------------------------- tokens


def test_identical_values_share_a_token_and_distinct_values_do_not(masker: Masker) -> None:
    r1 = masker.mask_text("a alice.moreau@example.com b omar.haddad@example.com")
    r2 = masker.mask_text("again alice.moreau@example.com")
    assert r1.text == "a <EMAIL_1> b <EMAIL_2>"
    assert r2.text == "again <EMAIL_1>"
    assert r1.counts == {"EMAIL": 2}


def test_preexisting_tokens_are_not_reissued(masker: Masker) -> None:
    result = masker.mask_text("<EMAIL_1> and alice.moreau@example.com")
    assert result.text == "<EMAIL_1> and <EMAIL_2>"


def test_masking_is_idempotent_on_mixed_content(masker: Masker) -> None:
    text = " | ".join(t for _, t, _ in CATEGORY_SAMPLES) + "\n" + PROTECTED_TEXT
    once = masker.mask_text(text).text
    twice = masker.mask_text(once)
    assert twice.text == once
    assert twice.counts == {}


# --------------------------------------------------------------------------- records


def test_mask_record_is_field_aware(masker: Masker) -> None:
    record = {
        "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
        "span_id": "00f067aa0ba902b7",
        "commit": "9c1e2b4",
        "exception": {"type": "System.Text.Json.JsonException"},
        "customerName": "Tomas Varga",
        "dob": "1985-11-30",
        "message": "Payment failed for omar.haddad@example.com",
        "stack": ["   at SampleShop.Payments.Charge(Order order) in C:\\src\\Payments.cs:line 7"],
        "delivery_count": 10,
        "nested": [{"phone": "202-555-0101"}],
    }
    result = masker.mask_record(record)
    out = result.masked
    assert out["trace_id"] == record["trace_id"]
    assert out["span_id"] == record["span_id"]
    assert out["commit"] == record["commit"]
    assert out["exception"]["type"] == "System.Text.Json.JsonException"
    assert out["customerName"] == "<PERSON_NAME_1>"
    assert out["dob"] == "<DATE_OF_BIRTH_1>"
    assert out["message"] == "Payment failed for <EMAIL_1>"
    assert out["stack"] == record["stack"]
    assert out["delivery_count"] == 10
    assert out["nested"][0]["phone"] == "<PHONE_1>"
    assert result.counts == {"PERSON_NAME": 1, "DATE_OF_BIRTH": 1, "EMAIL": 1, "PHONE": 1}
    assert masker.mask_record(out).masked == out  # idempotent


def test_protected_field_with_non_identifier_value_is_still_masked(masker: Masker) -> None:
    out = masker.mask_record({"correlation_id": "alice.moreau@example.com"}).masked
    assert out == {"correlation_id": "<EMAIL_1>"}


# --------------------------------------------------------------------------- custom rules


def test_custom_rules_and_allow_list() -> None:
    rules = parse_custom_rules(
        {
            "rules": [{"name": "cust-ref", "category": "CUSTOMER_REF", "pattern": r"CUST-\d{6}"}],
            "allow_list": {
                "literals": ["support@example.com"],
                "patterns": [r"noreply@.*\.example\.com"],
            },
        }
    )
    m = Masker(
        detectors=[*Masker().detectors, *rules.detectors], allow_list=rules.allow_list
    )
    text = "CUST-004211 mailed support@example.com, noreply@mail.example.com and zoe.xu@example.com"
    result = m.mask_text(text)
    assert result.text == (
        "<CUSTOMER_REF_1> mailed support@example.com, noreply@mail.example.com and <EMAIL_1>"
    )
    assert result.counts == {"CUSTOMER_REF": 1, "EMAIL": 1}


@pytest.mark.parametrize(
    "doc",
    [
        {"rules": [{"category": "X", "pattern": "("}]},
        {"rules": [{"category": "lower", "pattern": "x"}]},
        {"rules": [{"category": "X", "pattern": "a*"}]},
        {"rules": [{"category": "X", "pattern": "a", "group": 2}]},
        {"rules": [{"category": "X", "pattern": "a", "bogus": 1}]},
        {"allow_list": {"patterns": ["["]}},
        {"unknown": []},
    ],
)
def test_invalid_custom_rules_raise_masking_error(doc: dict) -> None:
    with pytest.raises(MaskingError):
        parse_custom_rules(doc)


def test_missing_default_rules_file_is_ignored(tmp_path) -> None:
    rules = load_custom_rules("./i2f.masking.yaml", base_dir=tmp_path)
    assert rules.detectors == () and not rules.allow_list


def test_missing_explicit_rules_file_is_an_error(tmp_path) -> None:
    with pytest.raises(MaskingError):
        load_custom_rules("./team-rules.yaml", base_dir=tmp_path)


def test_build_masker_loads_rules_file(tmp_path) -> None:
    (tmp_path / "i2f.masking.yaml").write_text(
        "rules:\n  - category: CUSTOMER_REF\n    pattern: 'CUST-\\d{6}'\n", encoding="utf-8"
    )
    m = build_masker(MaskingConfig(), base_dir=tmp_path)
    assert m.mask_text("ref CUST-123456").text == "ref <CUSTOMER_REF_1>"


# --------------------------------------------------------------------------- failure modes


class _Boom:
    category = "EMAIL"

    def find(self, text: str):
        raise RuntimeError("detector crashed on alice.moreau@example.com")


def test_detector_exception_raises_masking_error_without_content() -> None:
    m = Masker(detectors=[_Boom()])
    with pytest.raises(MaskingError) as info:
        m.mask_text("alice.moreau@example.com")
    assert "alice" not in str(info.value)


def test_timeout_raises_masking_error() -> None:
    ticks = iter([0.0, 10.0, 20.0, 30.0])
    m = Masker(timeout_s=5.0, clock=lambda: next(ticks))
    with pytest.raises(MaskingError, match="timed out"):
        m.mask_text("alice.moreau@example.com")


def test_non_text_input_raises_masking_error(masker: Masker) -> None:
    with pytest.raises(MaskingError):
        masker.mask_text(b"bytes")  # type: ignore[arg-type]


# --------------------------------------------------------------------------- vault


def test_vault_is_not_serialisable_and_repr_hides_values() -> None:
    v = Vault()
    v.token_for("EMAIL", "alice.moreau@example.com")
    assert "alice" not in repr(v)
    with pytest.raises(TypeError):
        pickle.dumps(v)


def test_vault_rejects_invalid_category() -> None:
    with pytest.raises(MaskingError):
        Vault().token_for("not-valid", "x")


def test_encrypted_file_vault_round_trip(tmp_path) -> None:
    key = os.urandom(32)
    path = tmp_path / "run" / "masking.vault"
    v1 = EncryptedFileVault(path, key)
    assert v1.token_for("EMAIL", "alice.moreau@example.com") == "<EMAIL_1>"
    assert b"alice" not in path.read_bytes()
    v2 = EncryptedFileVault(path, key)
    assert v2.token_for("EMAIL", "alice.moreau@example.com") == "<EMAIL_1>"
    assert v2.token_for("EMAIL", "omar.haddad@example.com") == "<EMAIL_2>"
    with pytest.raises(MaskingError):
        EncryptedFileVault(path, os.urandom(32))


def test_create_vault_selects_by_config(tmp_path) -> None:
    assert type(create_vault(MaskingConfig())) is Vault
    env = {"I2F_VAULT_KEY": base64.b64encode(os.urandom(32)).decode()}
    v = create_vault(MaskingConfig(vault="encrypted_file"), run_id="run_x", runs_dir=tmp_path, env=env)
    assert isinstance(v, EncryptedFileVault)
    with pytest.raises(MaskingError):
        create_vault(MaskingConfig(vault="encrypted_file"), run_id="run_x", runs_dir=tmp_path, env={})


def test_allow_list_helper() -> None:
    allow = AllowList(frozenset({"a@example.com"}), ())
    assert allow.allows("a@example.com") and not allow.allows("b@example.com")
    assert RegexDetector("EMAIL", r"x+").find("axxb")[0].value == "xx"


# --------------------------------------------------------------------------- hex secrets after labels
# Wave-A gap: lowercase hex 7-40 chars is soft-protected as a git SHA / span ID, so a bare
# hex key after a credential label used to pass unmasked. All values are synthetic.

_HEX32 = "3f9a1c2b7d4e5f60a1b2c3d4e5f6a7b8"


@pytest.mark.parametrize(
    "text, secret",
    [
        (f"x-api-key={_HEX32}", _HEX32),
        ("api_key: 3f9a1c2b7d4e5f60", "3f9a1c2b7d4e5f60"),
        ("token=deadbeef1234", "deadbeef1234"),
        ("secret=abc1234", "abc1234"),
        ("auth_token=ab12cd34ef56", "ab12cd34ef56"),
        ('{"x-api-key": "3f9a1c2b7d4e5f60a1b2"}', "3f9a1c2b7d4e5f60a1b2"),
        ("request header X-Api-Key: '3f9a1c2b7d4e' rejected", "3f9a1c2b7d4e"),
        (f"Ocp-Apim-Subscription-Key={_HEX32}", _HEX32),
    ],
)
def test_hex_value_after_credential_label_is_masked_as_api_key(text: str, secret: str) -> None:
    result = Masker().mask_text(text)
    assert secret not in result.text
    assert "<API_KEY_1>" in result.text
    assert result.counts == {C.API_KEY: 1}


def test_hex_identifiers_without_credential_label_stay_protected() -> None:
    text = ("trace_id=4bf92f3577b34da6a3ce929d0e0e4736 span_id=00f067aa0ba902b7 "
            "commit=9fceb02d0ae598e95dc970b74767f19372d61af8 deployed 9fceb02 ok")
    result = Masker().mask_text(text)
    assert result.text == text
    assert not result.counts


def test_generic_label_needs_a_digit_so_prose_is_untouched() -> None:
    text = "token: CancellationToken was cancelled"
    assert Masker().mask_text(text).text == text


def test_credential_fields_in_records_are_masked_but_id_fields_are_not() -> None:
    record = {
        "x-api-key": "3f9a1c2b7d4e5f60",
        "token": "deadbeef1234",
        "secret": "abc1234",
        "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
        "span_id": "00f067aa0ba902b7",
        "commit": "9fceb02",
    }
    result = Masker().mask_record(record)
    masked = result.masked
    for key in ("x-api-key", "token", "secret"):
        assert masked[key].startswith("<API_KEY_"), key
    for key in ("trace_id", "span_id", "commit"):
        assert masked[key] == record[key]
    assert result.counts == {C.API_KEY: 3}


def test_custom_protected_patterns_also_drop_labelled_hex() -> None:
    import re

    from incident_to_fix.masking import SOFT_PATTERNS

    masker = Masker(protected=[(n, p) for n, p in SOFT_PATTERNS] + [("X", re.compile("zzz"))])
    assert "3f9a1c2b7d4e5f60" not in masker.mask_text("api_key=3f9a1c2b7d4e5f60").text
