"""Schema validation tests — every dataset record must pass its schema."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from ai_soc.validation import load_schema, validate

ROOT = Path(__file__).resolve().parent.parent


def _load_jsonl(path):
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_alert_dataset_passes_schema():
    schema = load_schema(str(ROOT / "schemas" / "alert.schema.json"))
    alerts = _load_jsonl(ROOT / "datasets" / "alerts.jsonl")
    assert len(alerts) == 10
    for alert in alerts:
        data = {k: v for k, v in alert.items() if k != "label"}
        assert validate(data, schema) == [], f"schema errors for {alert['alert_id']}"


def test_phishing_dataset_passes_schema():
    schema = load_schema(str(ROOT / "schemas" / "phishing.schema.json"))
    samples = json.loads((ROOT / "datasets" / "phishing-samples.json").read_text())[
        "samples"
    ]
    assert len(samples) == 5
    for mail in samples:
        data = {k: v for k, v in mail.items() if k != "label"}
        assert validate(data, schema) == [], f"schema errors for {mail['message_id']}"


def test_schemas_are_valid_json():
    for schema_file in (ROOT / "schemas").glob("*.json"):
        json.loads(schema_file.read_text(encoding="utf-8"))


def test_validation_rejects_bad_input():
    schema = load_schema(str(ROOT / "schemas" / "alert.schema.json"))
    assert validate({"title": "x"}, schema)  # missing required fields
    bad = {
        "alert_id": "X",
        "title": "t",
        "severity": "extreme",
        "category": "other",
        "source": "s",
        "timestamp": "2026-01-01T00:00:00Z",
    }
    assert validate(bad, schema)  # severity not in enum
