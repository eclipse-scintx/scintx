#!/usr/bin/env python3
# Copyright (c) 2026 Contributors to the Eclipse Foundation
#
# SPDX-License-Identifier: EPL-2.0

"""Check regeneration, stale inputs and the gateway's schema mappings."""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import generate_openapi as generator


class GenerationTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for name in ("schema", "openapi"):
            shutil.copytree(generator.ROOT / name, self.root / name)
        self.path = self.root / "openapi/scintx.openapi.yaml"
        self.script = self.root / "scripts/generate_openapi.py"
        self.script.parent.mkdir()
        shutil.copyfile(generator.__file__, self.script)

    def test_check_rejects_stale_input_without_fixing_it(self):
        original = self.path.read_bytes()
        source = self.root / "schema/aggregate-report.schema.json"
        report = json.loads(source.read_bytes())
        report["description"] = "Changed aggregate report"
        source.write_text(json.dumps(report), encoding="utf-8")

        result = subprocess.run(
            [sys.executable, self.script, "--check"], capture_output=True, text=True
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Run python3 scripts/generate_openapi.py", result.stderr)
        self.assertEqual(self.path.read_bytes(), original)

        subprocess.run([sys.executable, self.script], check=True, capture_output=True)
        regenerated = self.path.read_bytes()
        document = json.loads(regenerated)
        self.assertEqual(
            document["components"]["schemas"]["AggregateReport"],
            {
                **json.loads(original)["components"]["schemas"]["AggregateReport"],
                "description": report["description"],
            },
        )
        generator.generate(self.root, check=True)
        generator.generate(self.root, check=False)
        self.assertEqual(self.path.read_bytes(), regenerated)
        self.assertEqual(regenerated.split(b'"schemas":')[0], original.split(b'"schemas":')[0])

    def test_wrong_endpoint_is_rejected_in_both_modes(self):
        document = json.loads(self.path.read_bytes())
        route = document["paths"]["/v1/submissions/{id}/aggregate-report"]
        response = route["get"]["responses"]["200"]
        response["content"]["application/json"]["schema"]["$ref"] = (
            generator.COMPONENT + "PolicyReport"
        )
        broken = json.dumps(document).encode()
        self.path.write_bytes(broken)
        for check in (True, False):
            with self.subTest(check=check):
                with self.assertRaisesRegex(ValueError, "/aggregate-report.*AggregateReport"):
                    generator.generate(self.root, check=check)
                self.assertEqual(self.path.read_bytes(), broken)

    def test_malformed_path_fails_cleanly_without_writing(self):
        document = json.loads(self.path.read_bytes())
        document["paths"]["/preview"] = None
        broken = json.dumps(document).encode()
        self.path.write_bytes(broken)
        for args in (["--check"], []):
            with self.subTest(args=args):
                result = subprocess.run(
                    [sys.executable, self.script, *args], capture_output=True, text=True
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("/preview must be a JSON object", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertEqual(self.path.read_bytes(), broken)

    def test_manual_edit_to_generated_block_is_repaired(self):
        original = self.path.read_bytes()
        source = original.replace(b'"Artifact": {', b'"EditedArtifact": {', 1)
        self.assertNotEqual(source, original)
        self.path.write_bytes(source)
        with self.assertRaisesRegex(ValueError, "stale OpenAPI"):
            generator.generate(self.root, check=True)
        self.assertEqual(self.path.read_bytes(), source)
        generator.generate(self.root, check=False)
        self.assertEqual(self.path.read_bytes(), original)

    def test_duplicate_keys_rejected_before_writing(self):
        broken = self.path.read_bytes().replace(b'"schemas":', b'"schemas": {}, "schemas":', 1)
        self.path.write_bytes(broken)
        with self.assertRaisesRegex(ValueError, "duplicate JSON member"):
            generator.generate(self.root, check=False)
        self.assertEqual(self.path.read_bytes(), broken)


class MappingTest(unittest.TestCase):
    def setUp(self):
        self.schemas = generator.load_schemas(generator.ROOT / "schema")
        self.source = (generator.ROOT / "openapi/scintx.openapi.yaml").read_text(encoding="utf-8")
        self.document = json.loads(self.source)
        self.components = self.document["components"]["schemas"]

    def test_handwritten_examples_and_line_endings_are_preserved(self):
        example = '  "x-example": { "schemas": { "text": "}" } },\n'
        source = self.source.replace("{\n", "{\n" + example, 1)
        self.assertEqual(generator.render(source, self.schemas), source)
        windows = source.replace("\n", "\r\n")
        self.assertEqual(generator.render(windows, self.schemas), windows)

    def test_generated_block_follows_handwritten_indentation(self):
        self.document["info"]["x-example"] = {"schemas": {"text": "}"}}
        self.document["components"]["x-tail"] = {"schemas": {}}
        stale = json.loads(json.dumps(self.document))
        stale["components"]["schemas"] = {}
        for indent, newline in ((2, "\n"), (4, "\n"), ("\t", "\r\n")):
            with self.subTest(indent=indent, newline=newline):
                source = json.dumps(stale, indent=indent).replace("\n", newline)
                expected = json.dumps(self.document, indent=indent).replace("\n", newline)
                self.assertEqual(generator.render(source, self.schemas), expected)

    def test_single_line_documents_stay_compact(self):
        for separators in ((", ", ": "), (",", ":")):
            with self.subTest(separators=separators):
                source = json.dumps(self.document, separators=separators)
                self.assertEqual(generator.render(source, self.schemas), source)

    def test_malformed_objects_identify_the_input(self):
        for field in ("paths", "components"):
            with self.subTest(field=field):
                invalid = {**self.document, field: []}
                with self.assertRaisesRegex(ValueError, field):
                    generator.render(json.dumps(invalid), self.schemas)

        self.schemas["policy-report.schema.json"]["$defs"] = []
        with self.assertRaisesRegex(ValueError, "policy-report.schema.json"):
            generator.render(self.source, self.schemas)

    def test_input_file_order_does_not_change_output(self):
        reversed_schemas = dict(reversed(self.schemas.items()))
        self.assertEqual(generator.render(self.source, reversed_schemas), self.source)

    def test_nested_constraints_follow_the_canonical_schema(self):
        policy = self.schemas["policy-report.schema.json"]
        policy["$defs"]["triggeredRule"]["properties"]["id"]["minLength"] = 2
        components = generator.expected_components(self.schemas)
        self.assertEqual(components["PolicyTriggeredRule"]["properties"]["id"]["minLength"], 2)

    def test_component_points_at_wrong_schema(self):
        self.components["Submission"]["properties"]["artifact"]["$ref"] = (
            "#/components/schemas/Digest"
        )
        repaired = generator.render(json.dumps(self.document), self.schemas)
        submission = json.loads(repaired)["components"]["schemas"]["Submission"]
        self.assertEqual(
            submission["properties"]["artifact"], {"$ref": "#/components/schemas/Artifact"}
        )

    def test_missing_and_extra_components(self):
        del self.components["Digest"]
        self.components["Extra"] = {}
        repaired = generator.render(json.dumps(self.document), self.schemas)
        self.assertEqual(json.loads(repaired), json.loads(self.source))

    def test_create_must_reject_server_fields(self):
        selector = self.schemas["submission-create.schema.json"]["properties"]["artifact"]
        selector["not"]["anyOf"].pop()
        with self.assertRaisesRegex(ValueError, "SubmissionCreate"):
            generator.expected_components(self.schemas)

    def test_create_preserves_inline_constraints(self):
        purl = self.schemas["artifact.schema.json"]["properties"]["purl"]
        purl["pattern"] = "^pkg:"
        request = generator.expected_components(self.schemas)["SubmissionCreate"]
        selector = request["properties"]["artifact"]["oneOf"][0]
        self.assertEqual(selector["properties"]["purl"]["pattern"], "^pkg:")

    def test_artifact_changes_can_invalidate_create(self):
        self.schemas["artifact.schema.json"]["minProperties"] = 2
        with self.assertRaisesRegex(ValueError, "SubmissionCreate"):
            generator.expected_components(self.schemas)

    def test_digest_constraints_survive_extraction(self):
        digest = self.schemas["artifact.schema.json"]["properties"]["digest"]
        digest["oneOf"][0]["properties"]["value"]["pattern"] = ".+"
        generated = generator.expected_components(self.schemas)["Digest"]
        self.assertEqual(generated["oneOf"][0]["properties"]["value"]["pattern"], ".+")


class EndpointTest(unittest.TestCase):
    def setUp(self):
        source = generator.ROOT / "openapi/scintx.openapi.yaml"
        self.document = json.loads(source.read_bytes())
        self.paths = self.document["paths"]
        self.create = self.paths["/v1/submissions"]["post"]

    def test_wrong_success_references(self):
        submission = self.paths["/v1/submissions/{id}"]["get"]
        policy = self.paths["/v1/submissions/{id}/policy-report"]["get"]
        for response, model in (
            (self.create["responses"]["202"], "Submission"),
            (submission["responses"]["200"], "Submission"),
            (policy["responses"]["200"], "PolicyReport"),
        ):
            with self.subTest(model=model):
                entry = response["content"]["application/json"]
                original = entry["schema"]
                entry["schema"] = {"$ref": generator.COMPONENT + "AggregateReport"}
                with self.assertRaisesRegex(ValueError, model):
                    generator.check_endpoints(self.document)
                entry["schema"] = original

    def test_inline_request_cannot_replace_submission_create(self):
        content = self.create["requestBody"]["content"]
        content["application/json"]["schema"] = {"type": "object"}
        with self.assertRaisesRegex(ValueError, "SubmissionCreate"):
            generator.check_endpoints(self.document)

    def test_inline_schemas(self):
        content = self.create["requestBody"]["content"]
        schemas = [content["multipart/form-data"]["schema"]]
        for path in ("/healthz", "/readyz"):
            response = self.paths[path]["get"]["responses"]["200"]
            schemas.append(response["content"]["application/json"]["schema"])
        for schema in schemas:
            self.assertEqual(schema["type"], "object")
            self.assertNotIn("$ref", schema)

    def test_new_routes_and_response_codes_need_no_generator_edits(self):
        self.create["responses"]["403"] = {"$ref": "#/components/responses/Problem"}
        self.paths["/preview"] = {"get": {"responses": {"200": self.create["responses"]["202"]}}}
        generator.check_endpoints(self.document)

    def test_malformed_operation_and_responses(self):
        for operation in (None, {"responses": []}, {"responses": {"200": None}}):
            with self.subTest(operation=operation):
                self.paths["/preview"] = {"get": operation}
                with self.assertRaisesRegex(ValueError, "GET /preview.*JSON object"):
                    generator.check_endpoints(self.document)

    def test_nested_schema_cannot_reference_a_response(self):
        content = self.paths["/healthz"]["get"]["responses"]["200"]["content"]
        problem = {"$ref": "#/components/responses/Problem"}
        for schema in ({"items": problem}, {"allOf": [problem]}, {"oneOf": [{"items": problem}]}):
            with self.subTest(schema=schema):
                content["application/json"]["schema"] = schema
                with self.assertRaisesRegex(ValueError, "GET /healthz 200.*schemas"):
                    generator.check_endpoints(self.document)

    def test_nested_schema_references_and_literal_examples(self):
        content = self.paths["/healthz"]["get"]["responses"]["200"]["content"]
        content["application/json"]["schema"] = {
            "items": {"allOf": [{"$ref": generator.COMPONENT + "Artifact"}]},
            "example": {"$ref": "#/components/responses/Problem"},
        }
        generator.check_endpoints(self.document)

    def test_unknown_reference_on_new_route(self):
        schema = {"items": {"$ref": generator.COMPONENT + "Unknown"}}
        content = {"application/json": {"schema": schema}}
        self.paths["/preview"] = {"get": {"responses": {"200": {"content": content}}}}
        with self.assertRaisesRegex(ValueError, "GET /preview.*Unknown"):
            generator.check_endpoints(self.document)

    def test_unknown_reference_on_extra_status(self):
        self.create["responses"]["403"] = {"$ref": "#/components/responses/Missing"}
        with self.assertRaisesRegex(ValueError, "POST /v1/submissions.*Missing"):
            generator.check_endpoints(self.document)

    def test_default_response_must_resolve(self):
        self.create["responses"]["default"] = {"$ref": "#/components/responses/Unknown"}
        with self.assertRaisesRegex(ValueError, "default.*Unknown"):
            generator.check_endpoints(self.document)

    def test_new_route_request_must_resolve(self):
        request = {"$ref": "#/components/requestBodies/Missing"}
        self.paths["/preview"] = {"post": {"requestBody": request, "responses": {}}}
        with self.assertRaisesRegex(ValueError, "POST /preview request.*Missing"):
            generator.check_endpoints(self.document)

    def test_missing_schema_in_reusable_request(self):
        schema = {"$ref": generator.COMPONENT + "Unknown"}
        request = {"content": {"application/json": {"schema": schema}}}
        self.document["components"]["requestBodies"] = {"Preview": request}
        with self.assertRaisesRegex(ValueError, "Preview.*Unknown"):
            generator.check_endpoints(self.document)

    def test_property_names_can_match_schema_keywords(self):
        content = self.create["requestBody"]["content"]
        properties = content["multipart/form-data"]["schema"]["properties"]
        properties["default"] = {"$ref": generator.COMPONENT + "Unknown"}
        with self.assertRaisesRegex(ValueError, "request.*Unknown"):
            generator.check_endpoints(self.document)

    def test_literal_references_in_examples_are_data(self):
        entry = self.create["requestBody"]["content"]["application/json"]
        entry["example"] = {"$ref": "sample"}
        generator.check_endpoints(self.document)

    def test_response_cannot_reference_a_schema_directly(self):
        self.paths["/readyz"]["get"]["responses"]["503"] = {
            "$ref": "#/components/schemas/ProblemDetails"
        }
        with self.assertRaisesRegex(ValueError, "/readyz 503"):
            generator.check_endpoints(self.document)

    def test_shared_response_must_reference_problem_details(self):
        problem = self.document["components"]["responses"]["Problem"]
        problem["content"]["application/problem+json"]["schema"] = {
            "$ref": "#/components/schemas/Artifact"
        }
        with self.assertRaisesRegex(ValueError, "ProblemDetails"):
            generator.check_endpoints(self.document)

    def test_missing_submission_path_or_method_names_the_request_model(self):
        for paths in ({}, {"/v1/submissions": {}}):
            with self.subTest(paths=paths):
                with self.assertRaisesRegex(
                    ValueError, "POST /v1/submissions request.*SubmissionCreate"
                ):
                    generator.check_models(paths, self.document["components"])

    def test_missing_problem_response_names_the_model(self):
        with self.assertRaisesRegex(ValueError, "Problem response.*ProblemDetails"):
            generator.check_models(self.paths, {})

    def test_missing_response(self):
        del self.create["responses"]["202"]
        with self.assertRaisesRegex(ValueError, "202"):
            generator.check_endpoints(self.document)

    def test_missing_operation(self):
        del self.paths["/v1/submissions/{id}/aggregate-report"]
        with self.assertRaisesRegex(ValueError, "/aggregate-report"):
            generator.check_endpoints(self.document)


if __name__ == "__main__":
    unittest.main()
