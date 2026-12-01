"""Minimal JSON Schema validation (stdlib only).

Supports the subset of JSON Schema used by this project's schemas:
``type``, ``required``, ``properties``, ``items``, ``enum``,
``minimum``/``maximum``, ``minLength``, ``additionalProperties``.
This is a deliberate stdlib-only choice so the package has no runtime
dependencies. It is a validator, not a full JSON Schema implementation;
unsupported keywords are ignored and documented in schemas/README.
"""

from __future__ import annotations

from typing import Any

_TYPE_MAP = {
    "string": str,
    "integer": int,
    "number": (int, float),
    "boolean": bool,
    "object": dict,
    "array": list,
    "null": type(None),
}


class ValidationError(ValueError):
    """Raised when data does not satisfy a schema."""


def validate(data: Any, schema: dict, path: str = "$") -> list[str]:
    """Return a list of validation error strings (empty = valid)."""
    errors: list[str] = []
    schema_type = schema.get("type")
    if schema_type:
        # "type" may be a single type or a list of allowed types.
        types = [schema_type] if isinstance(schema_type, str) else schema_type
        if "integer" in types and isinstance(data, bool):
            errors.append(f"{path}: expected integer, got boolean")
            return errors
        expected = tuple(_TYPE_MAP[t] for t in types)
        if not isinstance(data, expected):
            errors.append(
                f"{path}: expected {' or '.join(types)}, got {type(data).__name__}"
            )
            return errors
    if "enum" in schema and data not in schema["enum"]:
        errors.append(f"{path}: value {data!r} not in enum {schema['enum']}")
    if (
        isinstance(data, str)
        and "minLength" in schema
        and len(data) < schema["minLength"]
    ):
        errors.append(f"{path}: string shorter than minLength {schema['minLength']}")
    if isinstance(data, (int, float)) and not isinstance(data, bool):
        if "minimum" in schema and data < schema["minimum"]:
            errors.append(f"{path}: {data} below minimum {schema['minimum']}")
        if "maximum" in schema and data > schema["maximum"]:
            errors.append(f"{path}: {data} above maximum {schema['maximum']}")
    if isinstance(data, dict):
        for field in schema.get("required", []):
            if field not in data:
                errors.append(f"{path}: missing required field '{field}'")
        props = schema.get("properties", {})
        for key, value in data.items():
            if key in props:
                errors.extend(validate(value, props[key], f"{path}.{key}"))
            elif schema.get("additionalProperties") is False:
                errors.append(f"{path}: unexpected field '{key}'")
    if isinstance(data, list) and "items" in schema:
        for i, item in enumerate(data):
            errors.extend(validate(item, schema["items"], f"{path}[{i}]"))
    return errors


def validate_or_raise(data: Any, schema: dict, label: str = "input") -> None:
    """Validate and raise ValidationError listing all problems."""
    errors = validate(data, schema)
    if errors:
        raise ValidationError(f"{label} failed schema validation: " + "; ".join(errors))


def load_schema(path: str) -> dict:
    """Load a JSON schema file from disk."""
    import json
    from pathlib import Path

    with Path(path).open(encoding="utf-8") as fh:
        return json.load(fh)
