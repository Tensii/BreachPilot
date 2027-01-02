"""Unit tests for reconHarvest.ingest_openapi (OpenAPI 3 / Swagger 2 parsing).

Run: python -m unittest tools/reconharvest/coverage/test_openapi.py
 or: python tools/reconharvest/coverage/test_openapi.py
"""
import json
import sys
import unittest
from pathlib import Path

RECON_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RECON_DIR))
_argv = sys.argv
sys.argv = [sys.argv[0]]
import reconHarvest as rh  # noqa: E402
sys.argv = _argv


def by_key(eps):
    return {(e["method"], e["path"]): e for e in eps}


class TestIngestOpenAPI(unittest.TestCase):
    def test_openapi3_with_ref_request_body(self):
        spec = json.dumps({
            "openapi": "3.0.0",
            "paths": {
                "/api/users": {
                    "get": {"parameters": [{"name": "role", "in": "query"}]},
                    "post": {"requestBody": {"content": {"application/json": {
                        "schema": {"$ref": "#/components/schemas/User"}}}}},
                },
                "/api/users/{id}": {"get": {"parameters": [{"name": "id", "in": "path"}]}},
            },
            "components": {"schemas": {"User": {"properties": {
                "name": {}, "email": {}, "role": {}}}}},
        })
        eps = by_key(rh.ingest_openapi(spec, "http://h"))
        self.assertEqual(eps[("GET", "/api/users")]["query"], ["role"])
        self.assertEqual(eps[("POST", "/api/users")]["body_fields"], ["email", "name", "role"])
        self.assertIn(("GET", "/api/users/{id}"), eps)
        self.assertEqual(eps[("POST", "/api/users")]["url"], "http://h/api/users")

    def test_swagger2_body_param_with_ref(self):
        spec = json.dumps({
            "swagger": "2.0",
            "paths": {"/login": {"post": {"parameters": [
                {"name": "q", "in": "query"},
                {"name": "body", "in": "body", "schema": {"$ref": "#/definitions/Creds"}}]}}},
            "definitions": {"Creds": {"properties": {"username": {}, "password": {}}}},
        })
        eps = by_key(rh.ingest_openapi(spec, "http://h"))
        ep = eps[("POST", "/login")]
        self.assertEqual(ep["query"], ["q"])
        self.assertEqual(ep["body_fields"], ["password", "username"])

    def test_allof_composition_merges_fields(self):
        spec = json.dumps({
            "openapi": "3.0.0",
            "paths": {"/x": {"post": {"requestBody": {"content": {"application/json": {
                "schema": {"allOf": [
                    {"properties": {"a": {}}},
                    {"$ref": "#/components/schemas/B"}]}}}}}}},
            "components": {"schemas": {"B": {"properties": {"b": {}}}}},
        })
        eps = by_key(rh.ingest_openapi(spec, ""))
        self.assertEqual(eps[("POST", "/x")]["body_fields"], ["a", "b"])

    def test_path_level_parameters_apply_to_methods(self):
        spec = json.dumps({
            "openapi": "3.0.0",
            "paths": {"/s": {
                "parameters": [{"name": "shared", "in": "query"}],
                "get": {"parameters": [{"name": "own", "in": "query"}]}}},
        })
        eps = by_key(rh.ingest_openapi(spec, ""))
        self.assertEqual(eps[("GET", "/s")]["query"], ["own", "shared"])

    def test_junk_and_empty_return_empty(self):
        self.assertEqual(rh.ingest_openapi("not a spec", "http://h"), [])
        self.assertEqual(rh.ingest_openapi("", "http://h"), [])
        self.assertEqual(rh.ingest_openapi(json.dumps({"openapi": "3.0.0"}), "http://h"), [])

    def test_circular_ref_terminates(self):
        spec = json.dumps({
            "openapi": "3.0.0",
            "paths": {"/c": {"post": {"requestBody": {"content": {"application/json": {
                "schema": {"$ref": "#/components/schemas/Node"}}}}}}},
            "components": {"schemas": {"Node": {"properties": {"self": {}},
                                                "allOf": [{"$ref": "#/components/schemas/Node"}]}}},
        })
        eps = by_key(rh.ingest_openapi(spec, ""))  # must not hang / recurse forever
        self.assertIn("self", eps[("POST", "/c")]["body_fields"])


if __name__ == "__main__":
    unittest.main()
