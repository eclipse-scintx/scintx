#!/usr/bin/env python3
# Copyright (c) 2026 Contributors to the Eclipse Foundation
#
# SPDX-License-Identifier: EPL-2.0

"""Generate OpenAPI components from the gateway's canonical JSON Schemas."""

from __future__ import annotations

import argparse
import difflib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMPONENT = "#/components/schemas/"
SCHEMAS = {
    "aggregate-report.schema.json": "AggregateReport",
    "artifact.schema.json": "Artifact",
    "policy-report.schema.json": "PolicyReport",
    "problem-details.schema.json": "ProblemDetails",
    "provider-report.schema.json": "ProviderReport",
    "submission-create.schema.json": "SubmissionCreate",
    "submission.schema.json": "Submission",
}
DEFINITIONS = {
    "PolicyReport": {
        "triggeredRule": "PolicyTriggeredRule",
        "ruleMatch": "PolicyRuleMatch",
        "ruleEvidence": "PolicyRuleEvidence",
    },
    "ProviderReport": {
        "capabilityReport": "CapabilityReport",
        "checkReport": "CheckReport",
        "adapterError": "AdapterError",
        "finding": "Finding",
    },
}


def require_object(value, location):
    if not isinstance(value, dict):
        raise ValueError(f"{location} must be a JSON object")
    return value


def rewrite_refs(value, targets):
    if isinstance(value, list):
        return [rewrite_refs(item, targets) for item in value]
    if not isinstance(value, dict):
        return value
    result = {}
    for key, item in value.items():
        if key == "$ref":
            if item not in targets:
                raise ValueError(f"unmapped schema reference {item}")
            result[key] = COMPONENT + targets[item]
        else:
            result[key] = rewrite_refs(item, targets)
    return result


def create_artifact(selector, artifact):
    # The JSON create request excludes both server-generated fields. OpenAPI
    # spells out the two remaining closed alternatives for client generators.
    if selector != {
        "$ref": COMPONENT + "Artifact",
        "not": {"anyOf": [{"required": ["contentMeta"]}, {"required": ["submittedPurl"]}]},
    }:
        raise ValueError("SubmissionCreate artifact exclusions differ from the supported mapping")
    # Require review if the artifact rules change under the inline expansion.
    fields = artifact["properties"]
    rules = {k: v for k, v in artifact.items() if k not in ("properties", "title", "description")}
    if fields.keys() != {"purl", "digest", "contentMeta", "submittedPurl"} or rules != {
        "type": "object",
        "additionalProperties": False,
        "minProperties": 1,
        "maxProperties": 2,
        "dependentRequired": {"submittedPurl": ["purl"]},
        "oneOf": [{"required": [key]} for key in ("purl", "digest", "contentMeta")],
    }:
        raise ValueError(
            "Review the SubmissionCreate mapping after changing Artifact selection rules"
        )
    return {
        "oneOf": [
            {
                "type": "object",
                "properties": {key: fields[key]},
                "required": [key],
                "additionalProperties": False,
            }
            for key in ("purl", "digest")
        ]
    }


def expected_components(schemas):
    if schemas.keys() != SCHEMAS.keys():
        raise ValueError(f"unmapped or missing schemas: {sorted(schemas.keys() ^ SCHEMAS.keys())}")
    components = {}
    for filename, name in SCHEMAS.items():
        schema = require_object(schemas[filename], filename).copy()
        if schema.pop("$schema") != "https://json-schema.org/draft/2020-12/schema":
            raise ValueError(f"{filename}: expected JSON Schema draft 2020-12")
        schema.pop("$id")
        names = DEFINITIONS.get(name, {})
        targets = {**SCHEMAS, **{f"#/$defs/{key}": target for key, target in names.items()}}
        schema = rewrite_refs(schema, targets)
        definitions = require_object(schema.pop("$defs", {}), f"{filename} $defs")
        changed = definitions.keys() ^ names.keys()
        if changed:
            raise ValueError(f"{filename}: unexpected or missing $defs: {sorted(changed)}")
        for key, target in names.items():
            components[target] = definitions[key]
        components[name] = schema

    artifact = components["Artifact"]
    require_object(artifact["properties"], "Artifact.properties")
    components["Digest"] = artifact["properties"]["digest"]
    artifact["properties"]["digest"] = {"$ref": COMPONENT + "Digest"}
    request = components["SubmissionCreate"]["properties"]
    request["artifact"] = create_artifact(request["artifact"], artifact)
    return components


# The SDKs pin the complete document. Keep this order independent of filesystem
# traversal and preserve the spelling and formatting of the handwritten paths.
COMPONENT_ORDER = (
    "Artifact",
    "Digest",
    "SubmissionCreate",
    "Submission",
    "ProviderReport",
    "CapabilityReport",
    "CheckReport",
    "AdapterError",
    "Finding",
    "ProblemDetails",
    "PolicyReport",
    "AggregateReport",
    "PolicyTriggeredRule",
    "PolicyRuleMatch",
    "PolicyRuleEvidence",
)


def unique_keys(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError(f"duplicate JSON member {name!r}")
        result[name] = value
    return result


def load_schemas(directory):
    return {
        path.name: json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)
        for path in directory.glob("*.schema.json")
    }


def check_refs(value, components, location, kind=None):
    """Check local references without following recursive schemas or reading example data."""
    if kind in ("requestBodies", "responses"):
        require_object(value, location)
    if isinstance(value, list):
        for item in value:
            check_refs(item, components, location, kind)
    if not isinstance(value, dict):
        return
    if "$ref" in value:
        ref = value["$ref"]
        if not isinstance(ref, str):
            raise ValueError(f"{location} must use a string reference")
        if kind and not ref.startswith(f"#/components/{kind}/"):
            raise ValueError(f"{location} must reference a component in {kind}")
        match = re.fullmatch(r"#/components/([^/]+)/([^/]+)", ref)
        if not match:
            raise ValueError(f"{location} requires a local component reference, got {ref}")
        section, name = match.groups()
        if name not in require_object(components.get(section, {}), f"components.{section}"):
            raise ValueError(f"{location} has an unresolved component reference {ref}")
    for key, item in value.items():
        if key in ("properties", "patternProperties", "$defs") and isinstance(item, dict):
            for schema in item.values():
                check_refs(schema, components, location, "schemas")
        elif key not in ("example", "examples", "default", "enum", "const"):
            child_kind = "schemas" if kind == "schemas" or key == "schema" else None
            check_refs(item, components, location, child_kind)


def check_model(body, location, model, media="application/json"):
    try:
        ref = body["content"][media]["schema"]["$ref"]
    except (KeyError, TypeError):
        ref = None
    if ref != COMPONENT + model:
        raise ValueError(f"{location} {media} must reference {COMPONENT}{model}")


def check_endpoints(document):
    paths = require_object(document.get("paths"), "paths")
    components = document["components"]
    for section in ("requestBodies", "responses"):
        bodies = require_object(components.get(section, {}), f"components.{section}")
        for name, body in bodies.items():
            check_refs(body, components, f"components.{section}.{name}", section)
    for path, item in paths.items():
        for method, operation in require_object(item, path).items():
            if method not in ("get", "put", "post", "delete", "options", "head", "patch", "trace"):
                continue
            location = f"{method.upper()} {path}"
            require_object(operation, location)
            if "requestBody" in operation:
                check_refs(
                    operation["requestBody"], components, f"{location} request", "requestBodies"
                )
            responses = require_object(operation.get("responses"), f"{location} responses")
            for code, response in responses.items():
                check_refs(response, components, f"{location} {code}", "responses")

    check_models(paths, components)


def check_models(paths, components):
    """Catch swaps between existing models that a reference lookup would miss."""
    problem = components.get("responses", {}).get("Problem", {})
    check_model(problem, "Problem response", "ProblemDetails", "application/problem+json")
    create = paths.get("/v1/submissions", {}).get("post", {})
    check_model(create.get("requestBody", {}), "POST /v1/submissions request", "SubmissionCreate")
    check_model(
        create.get("responses", {}).get("202", {}), "POST /v1/submissions 202", "Submission"
    )
    submission = "/v1/submissions/{id}"
    for suffix, model in (
        ("", "Submission"),
        ("/aggregate-report", "AggregateReport"),
        ("/policy-report", "PolicyReport"),
    ):
        path = submission + suffix
        response = paths.get(path, {}).get("get", {}).get("responses", {}).get("200", {})
        check_model(response, f"GET {path} 200", model)


def format_components(source, match, ordered):
    line_start = source.rfind("\n", 0, match.start()) + 1
    prefix = source[line_start : match.start()]
    if prefix.strip():
        # Inline objects can be space-separated or minified.
        separators = None if match.group().endswith(" ") else (",", ":")
        return json.dumps(ordered, ensure_ascii=False, separators=separators)

    # The schemas key is two levels deep, even when its old value is empty.
    indent = prefix[: len(prefix) // 2]
    newline = "\r\n" if source[:line_start].endswith("\r\n") else "\n"
    block = json.dumps(ordered, ensure_ascii=False, indent=indent)
    return block.replace("\n", newline + prefix)


def render(source, schemas):
    """Replace only the value of components.schemas in the JSON-form OpenAPI file."""
    document = require_object(json.loads(source, object_pairs_hook=unique_keys), "OpenAPI document")
    components = require_object(document.get("components"), "components")
    require_object(components.get("schemas"), "components.schemas")
    expected = expected_components(schemas)
    if expected.keys() != set(COMPONENT_ORDER):
        raise ValueError("update the OpenAPI component order for the changed schema inventory")
    ordered = {name: expected[name] for name in COMPONENT_ORDER}

    # Resolve references against the replacement so regeneration can repair stale output.
    components["schemas"] = ordered
    check_endpoints(document)

    # Locate the JSON value, even when a description contains braces or
    # an example has its own "schemas" key. Only replace the top-level map
    # under components, keeping the rest of the file byte-for-byte intact.
    for match in re.finditer(r'(?<!\\)"schemas"\s*:\s*', source):
        start = match.end()
        _, end = json.JSONDecoder().raw_decode(source, start)
        probe = source[:start] + "null" + source[end:]
        if json.loads(probe)["components"]["schemas"] is None:
            block = format_components(source, match, ordered)
            return source[:start] + block + source[end:]
    raise ValueError("could not locate components.schemas in the OpenAPI document")


def generate(root, *, check):
    path = root / "openapi/scintx.openapi.json"
    source = path.read_bytes().decode("utf-8")
    schemas = load_schemas(root / "schema")
    updated = render(source, schemas)
    if source == updated:
        return
    if check:
        diff = difflib.unified_diff(
            source.splitlines(),
            updated.splitlines(),
            fromfile="openapi/scintx.openapi.json",
            tofile="regenerated OpenAPI",
            lineterm="",
        )
        raise ValueError(
            "stale OpenAPI components. Run python3 scripts/generate_openapi.py "
            "and commit the regenerated file.\n" + "\n".join(diff)
        )
    path.write_text(updated, encoding="utf-8", newline="\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail on drift without writing files")
    args = parser.parse_args()
    try:
        generate(ROOT, check=args.check)
    except (KeyError, OSError, TypeError, ValueError) as error:
        sys.exit(f"OpenAPI generation failed: {error}")
    if args.check:
        print("OpenAPI components and endpoint references are current")
    else:
        print("Generated OpenAPI components")


if __name__ == "__main__":
    main()
