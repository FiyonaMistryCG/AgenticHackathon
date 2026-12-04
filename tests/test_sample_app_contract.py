"""Cross-language guards between the .NET sample app and the Python core (task 11.1)."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import yaml

from incident_to_fix.analyzers.deadletter import ORDER_PLACED_V1_SCHEMA

SAMPLE_APP = Path(__file__).resolve().parents[1] / "sample-app"


def test_golden_order_placed_sample_matches_python_contract() -> None:
    # The .NET Shared.Tests assert ContractSerializer output equals this same golden file.
    doc = json.loads((SAMPLE_APP / "contracts" / "order-placed.v1.sample.json").read_text("utf-8"))
    validator = jsonschema.Draft202012Validator(
        ORDER_PLACED_V1_SCHEMA, format_checker=jsonschema.FormatChecker()
    )
    assert list(validator.iter_errors(doc)) == []
    assert list(validator.iter_errors({**doc, "couponCode": None})) == []
    renamed = {k if k != "customerId" else "customerRef": v for k, v in doc.items()}
    assert list(validator.iter_errors(renamed)) != []


def test_components_yaml_maps_services_to_existing_dirs() -> None:
    doc = yaml.safe_load((SAMPLE_APP / "components.yaml").read_text("utf-8"))["components"]
    assert {"OrderService", "FulfilmentWorker"} <= doc.keys()
    assert "src/Shared.Contracts" in doc["FulfilmentWorker"]["paths"]
    for name, entry in doc.items():
        for rel in entry["paths"]:
            assert (SAMPLE_APP / rel).exists(), f"{name}: {rel} does not exist"
