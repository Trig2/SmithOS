#!/usr/bin/env python3
"""Validate SmithOS device enrollment and inventory JSON Schema contracts."""
import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[4]
SCHEMA_DIR = ROOT / "agent-os/contracts/schemas"
FIXTURE_DIR = Path(__file__).resolve().parent
CASES = [
    ("device-enrollment-request.schema.json", "valid-enrollment-request.json", True),
    ("device-enrollment-request.schema.json", "invalid-enrollment-request-tenant-override.json", False),
    ("device-enrollment-challenge.schema.json", "valid-enrollment-challenge.json", True),
    ("device-enrollment-challenge.schema.json", "invalid-enrollment-challenge-expired-format.json", False),
    ("device-enrollment-proof.schema.json", "valid-enrollment-proof.json", True),
    ("device-enrollment-proof.schema.json", "invalid-enrollment-proof-replay-fields.json", False),
    ("device-record.schema.json", "valid-device-record.json", True),
    ("device-record.schema.json", "invalid-device-record-client-authority.json", False),
    ("device-inventory-snapshot.schema.json", "valid-inventory-snapshot.json", True),
    ("device-inventory-snapshot.schema.json", "invalid-inventory-snapshot-private-data.json", False),
]

def load(path):
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)

def main():
    schemas = {}
    for name in ("device-enrollment-request.schema.json", "device-enrollment-challenge.schema.json", "device-inventory-snapshot.schema.json", "device-enrollment-proof.schema.json", "device-record.schema.json"):
        schemas[name] = load(SCHEMA_DIR / name)
        Draft202012Validator.check_schema(schemas[name])
    for schema_name, fixture_name, should_pass in CASES:
        validator = Draft202012Validator(schemas[schema_name], format_checker=FormatChecker())
        errors = sorted(validator.iter_errors(load(FIXTURE_DIR / fixture_name)), key=lambda error: str(list(error.path)))
        if should_pass and errors:
            raise SystemExit(f"FAIL {fixture_name}: unexpectedly invalid: {errors[0].message}")
        if not should_pass and not errors:
            raise SystemExit(f"FAIL {fixture_name}: unexpectedly valid")
        print(f"PASS {fixture_name}: {'accepted' if should_pass else 'rejected as expected'}")
    print(f"Validated {len(CASES)} device fleet contract fixtures.")

if __name__ == "__main__":
    main()
