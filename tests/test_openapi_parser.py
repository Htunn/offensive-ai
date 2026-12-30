"""Tests for OpenAPI v3 JSON adapter (SPEC-004 / AC-4 / DF-6..DF-8 / ADR-003 / SDR-004)."""

from __future__ import annotations

import json

import pytest

from offensive_ai.core.lateral_movement_planner import ScopeGuard
from offensive_ai.exceptions import ConfigError
from offensive_ai.utils.openapi_parser import (
    MAX_OPENAPI_BYTES,
    load_openapi_endpoints,
    parse_openapi_json,
)


def _sample_spec(servers: list[dict[str, str]]) -> dict:
    return {
        "openapi": "3.0.3",
        "info": {"title": "Demo API"},
        "servers": servers,
        "paths": {
            "/users/{id}": {
                "get": {
                    "operationId": "getUser",
                    "parameters": [
                        {"name": "id", "in": "path", "required": True},
                        {"name": "expand", "in": "query"},
                    ],
                },
                "post": {
                    "operationId": "updateUser",
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"email": {"type": "string"}, "role": {"type": "string"}},
                                }
                            }
                        }
                    },
                },
            }
        },
    }


def test_parse_openapi_converts_to_postman_endpoints_and_rejects_out_of_scope_servers():
    guard = ScopeGuard(frozenset({"api.example.com"}))
    spec = _sample_spec(
        [
            {"url": "https://evil.example.org/v1"},
            {"url": "https://api.example.com/v1"},
        ]
    )
    title, endpoints, rejected = parse_openapi_json(spec, guard=guard)
    assert title == "Demo API"
    assert rejected == ["https://evil.example.org/v1"]
    assert len(endpoints) == 2
    assert endpoints[0].method == "GET"
    assert endpoints[0].url == "https://api.example.com/v1/users/{id}"
    assert endpoints[0].path_params == ["id"]
    assert endpoints[0].query_params == {"expand": ""}
    assert endpoints[1].method == "POST"
    assert json.loads(endpoints[1].body) == {"email": "", "role": ""}


def test_parse_openapi_enforces_max_operations_cap():
    guard = ScopeGuard(frozenset({"api.example.com"}))
    paths = {f"/item/{i}": {"get": {"operationId": f"getItem{i}"}} for i in range(10)}
    spec = {"openapi": "3.0.0", "servers": [{"url": "https://api.example.com"}], "paths": paths}
    _title, endpoints, _rejected = parse_openapi_json(spec, guard=guard, max_operations=3)
    assert len(endpoints) == 3


@pytest.mark.asyncio
async def test_load_openapi_rejects_out_of_scope_url_and_oversized_file(tmp_path):
    guard = ScopeGuard(frozenset({"api.example.com"}))
    with pytest.raises(ConfigError, match="out-of-scope"):
        await load_openapi_endpoints("https://evil.example.org/openapi.json", guard=guard)

    big_file = tmp_path / "big.json"
    big_file.write_bytes(b" " * (MAX_OPENAPI_BYTES + 1))
    with pytest.raises(ConfigError, match="byte limit"):
        await load_openapi_endpoints(str(big_file), guard=guard)

    yaml_file = tmp_path / "spec.yaml"
    yaml_file.write_text("openapi: 3.0.0\npaths: {}\n")
    with pytest.raises(ConfigError, match="JSON"):
        await load_openapi_endpoints(str(yaml_file), guard=guard)
