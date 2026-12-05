"""Validates JSON documents against a JSON schema whose $refs live in one directory.

Usage: python scripts/validate_schema.py <schema-dir> <schema-file> <document>...

CI uses it for SARIF 2.1.0 and CycloneDX 1.6 (bom-1.6.schema.json refers to
spdx.schema.json and jsf-0.82.schema.json, which must sit next to it).
Needs the jsonschema package (4.18 or later).
"""
import json
import pathlib
import sys

import jsonschema
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7


def main() -> int:
    if len(sys.argv) < 4:
        print(__doc__, file=sys.stderr)
        return 2
    schema_dir = pathlib.Path(sys.argv[1])
    schema = json.loads((schema_dir / sys.argv[2]).read_text(encoding="utf-8"))

    def retrieve(uri: str) -> Resource:
        name = uri.split("#", 1)[0].rstrip("/").rsplit("/", 1)[-1]
        contents = json.loads((schema_dir / name).read_text(encoding="utf-8"))
        return Resource.from_contents(contents, default_specification=DRAFT7)

    cls = jsonschema.validators.validator_for(schema, default=jsonschema.Draft7Validator)
    validator = cls(schema, registry=Registry(retrieve=retrieve))
    failed = False
    for path in sys.argv[3:]:
        doc = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
        errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.absolute_path))
        for e in errors[:20]:
            loc = "/".join(str(p) for p in e.absolute_path) or "(root)"
            print(f"{path}: {loc}: {e.message[:300]}")
        if errors:
            failed = True
            print(f"{path}: INVALID ({len(errors)} errors)")
        else:
            print(f"{path}: valid")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
