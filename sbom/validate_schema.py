#!/usr/bin/env python3
"""Validate CycloneDX 1.6 inventories against pinned local schemas, offline."""

import hashlib
import json
import sys
from importlib.metadata import version
from pathlib import Path

from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.exceptions import NoSuchResource

SCHEMAS = {
    "bom-1.6.schema.json": "3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93",
    "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
    "spdx.schema.json": "baa9d3bd1ed57b6751b0887edead6b5063ff53ff7429cf85d476c6c94af0166e",
}
BASE = "http://cyclonedx.org/schema/"


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON property")
        result[key] = value
    return result


def reject_constant(_value):
    raise ValueError("non-finite JSON number")


def parse(data):
    return json.loads(data, object_pairs_hook=unique_object, parse_constant=reject_constant)


def deny_retrieval(uri):
    # Never delegate to a network or filesystem resolver.
    raise NoSuchResource(ref=uri)


def validator(directory):
    registry = Registry(retrieve=deny_retrieval)
    schemas = {}
    for name, digest in SCHEMAS.items():
        data = (directory / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("schema digest mismatch")
        schema = parse(data)
        if schema.get("$id") != BASE + name:
            raise ValueError("schema identifier mismatch")
        Draft7Validator.check_schema(schema)
        schemas[name] = schema
        registry = registry.with_resource(BASE + name, Resource.from_contents(schema))
    return Draft7Validator(
        schemas["bom-1.6.schema.json"],
        registry=registry,
        format_checker=Draft7Validator.FORMAT_CHECKER,
    )


def main(argv):
    if len(argv) != 4:
        print("Usage: validate_schema.py SCHEMADIR SBOMFILE CBOMFILE", file=sys.stderr)
        return 2
    try:
        check = validator(Path(argv[1]))
    except Exception:
        print("Schema initialization failed. Check the three pinned local schemas.", file=sys.stderr)
        return 1
    failed = False
    for label, filename in zip(("SBOM", "CBOM"), argv[2:]):
        try:
            document = parse(Path(filename).read_bytes())
            if not isinstance(document, dict) or document.get("specVersion") != "1.6":
                raise ValueError("unexpected specification version")
            count = sum(1 for _ in check.iter_errors(document))
            if count:
                print(f"{label}: invalid ({count} schema errors)", file=sys.stderr)
                failed = True
            else:
                print(f"{label}: CycloneDX 1.6 schema valid")
        except Exception:
            # Validation errors can contain credentials or other document values.
            print(f"{label}: invalid or unreadable", file=sys.stderr)
            failed = True
    if not failed:
        print(f"Offline validation passed (jsonschema {version('jsonschema')})")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
