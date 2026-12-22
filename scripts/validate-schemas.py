#!/usr/bin/env python3
# Copyright (c) 2026 Contributors to the Eclipse Foundation
#
# SPDX-License-Identifier: EPL-2.0

"""Validate Eclipse SCINTX JSON Schemas against representative payloads."""

from __future__ import annotations

import json
import pathlib
import sys

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

SCHEMA_DIR = pathlib.Path(__file__).resolve().parent.parent / "schema"


def load_registry() -> tuple[Registry, dict[str, dict]]:
    resources = []
    schemas: dict[str, dict] = {}
    for p in sorted(SCHEMA_DIR.glob("*.schema.json")):
        data = json.loads(p.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(data)
        schemas[p.name] = data
        res = Resource.from_contents(data)
        resources.append((data["$id"], res))
        resources.append((f"https://scintx.example/schema/{p.name}", res))
    return Registry().with_resources(resources), schemas


FIXTURES = [
    (
        "artifact.schema.json",
        "artifact purl",
        {"purl": "pkg:npm/lodash@4.17.20"},
        True,
    ),
    (
        "artifact.schema.json",
        "artifact digest",
        {"digest": {"algorithm": "sha256", "value": "a" * 64}},
        True,
    ),
    (
        "artifact.schema.json",
        "artifact contentMeta",
        {"contentMeta": {"sha256": "a" * 64, "sizeBytes": 128, "filename": "pkg.tgz"}},
        True,
    ),
    (
        "artifact.schema.json",
        "artifact empty (should fail)",
        {},
        False,
    ),
    (
        "artifact.schema.json",
        "artifact multiple types (should fail)",
        {
            "purl": "pkg:npm/lodash@4.17.20",
            "digest": {"algorithm": "sha256", "value": "a" * 64},
        },
        False,
    ),
    (
        "submission-create.schema.json",
        "submission-create request",
        {"artifact": {"purl": "pkg:npm/lodash@4.17.20"}},
        True,
    ),
    (
        # Raw content must be uploaded via multipart/form-data. A JSON create
        # request with server-computed contentMeta must be rejected.
        "submission-create.schema.json",
        "submission-create with contentMeta (should fail)",
        {
            "artifact": {
                "contentMeta": {"sha256": "a" * 64, "sizeBytes": 128}
            }
        },
        False,
    ),
    (
        # The server keeps the client's spelling next to the canonical purl
        # when the two differ. Only allowed together with "purl".
        "artifact.schema.json",
        "artifact purl with submittedPurl",
        {
            "purl": "pkg:vscode-extension/acme/theme-pro@1.0.2",
            "submittedPurl": "pkg:vscode-extension/Acme/Theme-Pro@1.0.2",
        },
        True,
    ),
    (
        "artifact.schema.json",
        "artifact submittedPurl without purl (should fail)",
        {"submittedPurl": "pkg:vscode-extension/Acme/Theme-Pro@1.0.2"},
        False,
    ),
    (
        # "submittedPurl" is set by the server. A client must not send it.
        "submission-create.schema.json",
        "submission-create with submittedPurl (should fail)",
        {
            "artifact": {
                "purl": "pkg:npm/lodash@4.17.20",
                "submittedPurl": "pkg:NPM/lodash@4.17.20",
            }
        },
        False,
    ),
    (
        "submission.schema.json",
        "submission completed response with normalized provider reports",
        {
            "schemaVersion": "1",
            "id": "submission-" + "a" * 32,
            "status": "completed",
            "reason": "all_providers_completed",
            "attempts": 1,
            "acceptedAt": "2026-04-20T21:14:03Z",
            "completedAt": "2026-04-20T21:14:05Z",
            "artifact": {"purl": "pkg:npm/lodash@4.17.20"},
            "policy": {"id": "baseline-security", "version": "1.0.0"},
            "providerSummary": {
                "selected": 1,
                "completed": 1,
                "partial": 0,
                "undetermined": 0,
                "errored": 0,
            },
            "evidenceStatus": "complete",
            "policyVerdict": "satisfied",
            "reports": [
                {
                    "schemaVersion": "1",
                    "id": f"report-submission-{'a' * 32}-osv-1",
                    "providerRunId": f"submission-{'a' * 32}-osv-1",
                    "provider": "osv",
                    "adapterVersion": "0.1.0",
                    "capabilities": {
                        "vulnerabilities": {
                            "status": "completed",
                            "checks": {
                                "known-vulnerabilities": {
                                    "status": "evaluated",
                                    "findings": [
                                        {
                                            "id": "GHSA-35jh-r3h4-6jhm",
                                            "type": "vulnerability",
                                            "severity": "high",
                                            "title": "Command Injection in lodash",
                                            "artifact": {"purl": "pkg:npm/lodash@4.17.20"},
                                            "identifiers": [
                                                "GHSA-35jh-r3h4-6jhm",
                                                "CVE-2021-23337",
                                            ],
                                            "metadata": {
                                                "aliases": ["CVE-2021-23337"],
                                            },
                                        }
                                    ],
                                }
                            },
                        }
                    },
                    "providerVerdict": None,
                    "responseMetadata": {
                        "endpoint": "https://api.osv.dev/v1/query",
                        "queryPurl": "pkg:npm/lodash@4.17.20",
                    },
                }
            ],
            "aggregateReport": {
                "schemaVersion": "1",
                "id": f"aggregate-submission-{'a' * 32}",
                "submission": {
                    "id": f"submission-{'a' * 32}",
                    "acceptedAt": "2026-11-23T00:00:00Z",
                },
                "artifact": {"purl": "pkg:npm/lodash@4.17.20"},
                "gateway": {
                    "instanceId": "gateway-001",
                    "version": "0.1.0",
                    "configuration": {
                        "revision": "abc123",
                        "snapshotRef": "config-snapshot-abc123",
                    },
                },
                "policy": {
                    "id": "baseline-security",
                    "version": "1.0.0",
                    "capabilities": ["threats", "vulnerabilities"],
                    "evaluationDeadlineMs": 600000,
                },
                "providers": [
                    {
                        "slug": "osv",
                        "adapterVersion": "0.1.0",
                        "available": True,
                        "eligible": True,
                        "selected": True,
                        "matched_capabilities": ["vulnerabilities"],
                        "reasons": [],
                        "providerRunId": f"submission-{'a' * 32}-osv-1",
                    }
                ],
                "providerRuns": [
                    {
                        "id": f"submission-{'a' * 32}-osv-1",
                        "provider": "osv",
                        "status": "completed",
                        "startedAt": "2026-11-23T00:00:00Z",
                        "completedAt": "2026-11-23T00:00:01Z",
                        "durationMs": 1000,
                        "reportId": f"report-submission-{'a' * 32}-osv-1",
                    }
                ],
                "providerReports": [],
            },
            "policyReport": {
                "schemaVersion": "1",
                "id": f"policy-report-submission-{'a' * 32}",
                "submissionId": f"submission-{'a' * 32}",
                "aggregateReportId": f"aggregate-submission-{'a' * 32}",
                "policy": {
                    "id": "baseline-security",
                    "version": "1.0.0",
                },
                "artifact": {"purl": "pkg:npm/lodash@4.17.20"},
                "evaluationStatus": "completed",
                "evidenceStatus": "complete",
                "policyVerdict": "satisfied",
                "violations": [],
                "annotations": [
                    {
                        "id": "needs-review",
                        "description": "Artifact has high-severity findings",
                        "matches": [
                            {
                                "artifact": {"purl": "pkg:npm/lodash@4.17.20"},
                                "evidence": [
                                    {
                                        "type": "finding",
                                        "capability": "vulnerabilities",
                                        "check": "known-vulnerabilities",
                                        "provider": "osv",
                                        "providerRunId": f"submission-{'a' * 32}-osv-1",
                                        "providerReportId": f"report-submission-{'a' * 32}-osv-1",
                                        "findingId": "GHSA-35jh-r3h4-6jhm",
                                    }
                                ],
                            }
                        ],
                    }
                ],
            },
        },
        True,
    ),
    (
        "policy-report.schema.json",
        "policy report invalid verdict (should fail)",
        {
            "schemaVersion": "1",
            "id": f"policy-report-submission-{'a' * 32}",
            "submissionId": f"submission-{'a' * 32}",
            "policy": {"id": "baseline-security", "version": "1.0.0"},
            "artifact": {"purl": "pkg:npm/lodash@4.17.20"},
            "evaluationStatus": "completed",
            "evidenceStatus": "complete",
            "policyVerdict": "allow",
            "violations": [],
            "annotations": [],
        },
        False,
    ),
    (
        "provider-report.schema.json",
        "provider report errored check",
        {
            "schemaVersion": "1",
            "id": "report-run-ossindex-1",
            "providerRunId": "run-ossindex-1",
            "provider": "ossindex",
            "adapterVersion": "0.1.0",
            "capabilities": {
                "vulnerabilities": {
                    "status": "errored",
                    "checks": {
                        "known-vulnerabilities": {
                            "status": "errored",
                            "findings": [],
                            "error": {
                                "code": "rate_limited",
                                "message": "HTTP 429 from upstream",
                                "retryable": True,
                            },
                        }
                    },
                }
            },
            "providerVerdict": None,
        },
        True,
    ),
    (
        "provider-report.schema.json",
        "provider report duplicate identifiers or invalid severity (should fail)",
        {
            "schemaVersion": "1",
            "id": "report-run-osv-1",
            "providerRunId": "run-osv-1",
            "provider": "osv",
            "adapterVersion": "0.1.0",
            "capabilities": {
                "vulnerabilities": {
                    "status": "completed",
                    "checks": {
                        "known-vulnerabilities": {
                            "status": "evaluated",
                            "findings": [
                                {
                                    "id": "GHSA-35jh-r3h4-6jhm",
                                    "type": "vulnerability",
                                    "severity": "high",
                                    "title": "Command Injection",
                                    "identifiers": [
                                        "GHSA-35jh-r3h4-6jhm",
                                        "GHSA-35jh-r3h4-6jhm",
                                    ],
                                }
                            ],
                        }
                    },
                }
            },
        },
        False,
    ),
    (
        # A submission where one provider answered and another failed.
        # "partial" must be accepted by the schema.
        "submission.schema.json",
        "submission partial response",
        {
            "schemaVersion": "1",
            "id": "submission-" + "c" * 32,
            "status": "partial",
            "reason": "partial_provider_failure",
            "acceptedAt": "2026-04-20T21:14:03Z",
            "completedAt": "2026-04-20T21:14:05Z",
            "artifact": {"purl": "pkg:npm/lodash@4.17.20"},
        },
        True,
    ),
    (
        "submission.schema.json",
        "submission failed response with reason",
        {
            "schemaVersion": "1",
            "id": "submission-" + "d" * 32,
            "status": "failed",
            "reason": "unsupported_artifact",
            "attempts": 1,
            "acceptedAt": "2026-04-20T21:14:03Z",
            "completedAt": "2026-04-20T21:14:04Z",
            "artifact": {"purl": "pkg:generic/foo@1.0.0"},
            "error": "submission execution failed",
        },
        True,
    ),
    (
        "submission.schema.json",
        "submission terminal status without reason (should fail)",
        {
            "schemaVersion": "1",
            "id": "submission-" + "e" * 32,
            "status": "completed",
            "acceptedAt": "2026-04-20T21:14:03Z",
            "completedAt": "2026-04-20T21:14:05Z",
            "artifact": {"purl": "pkg:npm/lodash@4.17.20"},
        },
        False,
    ),
    (
        "submission.schema.json",
        "submission running with terminal reason (should fail)",
        {
            "schemaVersion": "1",
            "id": "submission-" + "f" * 32,
            "status": "running",
            "reason": "all_providers_completed",
            "acceptedAt": "2026-04-20T21:14:03Z",
            "artifact": {"purl": "pkg:npm/lodash@4.17.20"},
        },
        False,
    ),
    (
        # A submission that was interrupted by one graceful shutdown and then
        # retried. "interruptions" must be accepted by the schema.
        "submission.schema.json",
        "submission running after a shutdown interruption",
        {
            "schemaVersion": "1",
            "id": "submission-" + "b" * 32,
            "status": "running",
            "attempts": 2,
            "interruptions": 1,
            "acceptedAt": "2026-04-20T21:14:03Z",
            "artifact": {"purl": "pkg:npm/lodash@4.17.20"},
        },
        True,
    ),
    (
        "submission.schema.json",
        "submission invalid id format (should fail)",
        {
            "schemaVersion": "1",
            "id": "submission-short",
            "status": "completed",
            "reason": "all_providers_completed",
            "acceptedAt": "2026-04-20T21:14:03Z",
            "completedAt": "2026-04-20T21:14:05Z",
            "artifact": {"purl": "pkg:npm/lodash@4.17.20"},
        },
        False,
    ),
    (
        "problem-details.schema.json",
        "problem-details basic",
        {
            "type": "https://scintx.example/problems/validation_failed",
            "title": "validation_failed",
            "status": 422,
            "detail": "invalid purl",
        },
        True,
    ),
]


def main() -> int:
    print("== Eclipse SCINTX schema validation ==\n")
    registry, schemas = load_registry()
    passed = 0
    failed = 0

    for schema_name, label, instance, should_pass in FIXTURES:
        validator = Draft202012Validator(schemas[schema_name], registry=registry)
        errors = list(validator.iter_errors(instance))
        ok = (len(errors) == 0) if should_pass else (len(errors) > 0)
        if ok:
            passed += 1
            suffix = " (correctly rejected)" if not should_pass else ""
            print(f"  PASS  {label}{suffix}")
        else:
            failed += 1
            print(f"  FAIL  {label}: {[e.message for e in errors]}")

    print(f"\n{passed} passed, {failed} failed")
    if failed:
        return 1
    print("All schema validations complete")
    return 0


if __name__ == "__main__":
    sys.exit(main())
