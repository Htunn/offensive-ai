"""
OpenAPI v3.0 / v3.1 JSON -> ``PostmanEndpoint`` adapter (SPEC-004 / ADR-003).

Reuses the existing ``PostmanEndpoint`` model so ``PostmanScanner`` /
``PostmanAttacker`` security checks (missing auth, BOLA/IDOR, mass assignment,
injection, SSRF) apply to OpenAPI-described APIs without duplicating logic.
Enforces ``2 MB`` max document size (DF-8), ``50``/``200`` operation caps (DF-7),
JSON-only parsing (DF-6), and ``ScopeGuard`` checks on ``servers[].url`` (SDR-004).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from ..core.lateral_movement_planner import ScopeGuard
from ..exceptions import ConfigError
from ..models.postman_result import PostmanAuthInfo, PostmanEndpoint
from ..utils.constants import USER_AGENT

MAX_OPENAPI_BYTES = 2 * 1024 * 1024  # DF-8: 2 MB
DEFAULT_MAX_OPERATIONS = 50  # DF-7
MAX_OPERATIONS_CEILING = 200  # DF-7

_HTTP_METHODS = ("get", "post", "put", "patch", "delete")
_PATH_PARAM_RE = re.compile(r"\{([^{}]+)\}")


def _host_allowed(url: str, guard: ScopeGuard) -> bool:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    for declared in guard.declared_targets:
        decl_parsed = urlparse(declared if "://" in declared else f"//{declared}")
        decl_host = (decl_parsed.hostname or declared).lower()
        if url == declared or host == decl_host:
            return True
    return False


def parse_openapi_json(
    spec: dict[str, Any],
    *,
    guard: ScopeGuard,
    base_url_override: str | None = None,
    max_operations: int = DEFAULT_MAX_OPERATIONS,
) -> tuple[str, list[PostmanEndpoint], list[str]]:
    """Convert an OpenAPI v3 JSON dict into ``(title, endpoints, rejected_servers)``.

    Any server URL outside *guard* is rejected and never emitted into *endpoints*.
    """
    if not isinstance(spec, dict) or ("openapi" not in spec and "paths" not in spec):
        raise ConfigError("Document does not appear to be a valid OpenAPI v3 JSON specification.")

    title = str((spec.get("info") or {}).get("title") or "OpenAPI Spec")
    limit = max(1, min(int(max_operations), MAX_OPERATIONS_CEILING))
    rejected_servers: list[str] = []

    candidate_servers: list[str] = []
    if base_url_override:
        candidate_servers.append(base_url_override.rstrip("/"))
    for entry in spec.get("servers") or []:
        if isinstance(entry, dict) and isinstance(entry.get("url"), str):
            candidate_servers.append(entry["url"].rstrip("/"))

    allowed_base: str | None = None
    for srv in candidate_servers:
        if srv.startswith(("http://", "https://")):
            if _host_allowed(srv, guard):
                allowed_base = srv
                break
            rejected_servers.append(srv)
        elif srv.startswith("/") and base_url_override:
            joined = f"{base_url_override.rstrip('/')}{srv}"
            if _host_allowed(joined, guard):
                allowed_base = joined
                break

    if allowed_base is None:
        return title, [], rejected_servers

    global_security = spec.get("security")
    endpoints: list[PostmanEndpoint] = []

    paths = spec.get("paths") or {}
    for path_tmpl, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        for method in _HTTP_METHODS:
            op = path_item.get(method)
            if not isinstance(op, dict):
                continue
            if len(endpoints) >= limit:
                return title, endpoints, rejected_servers

            full_url = f"{allowed_base}{path_tmpl}"
            if not _host_allowed(full_url, guard):
                rejected_servers.append(full_url)
                continue

            params = list(path_item.get("parameters") or []) + list(op.get("parameters") or [])
            query_params: dict[str, str] = {}
            headers: dict[str, str] = {}
            for p in params:
                if not isinstance(p, dict):
                    continue
                pname = str(p.get("name") or "")
                pin = p.get("in")
                if pin == "query" and pname:
                    query_params[pname] = ""
                elif pin == "header" and pname:
                    headers[pname] = ""

            path_params = _PATH_PARAM_RE.findall(path_tmpl)
            body = ""
            body_mode = ""
            req_body = op.get("requestBody")
            if isinstance(req_body, dict):
                content = req_body.get("content") or {}
                if isinstance(content, dict) and "application/json" in content:
                    body_mode = "raw"
                    json_schema = (content["application/json"] or {}).get("schema") or {}
                    props = json_schema.get("properties") if isinstance(json_schema, dict) else None
                    if isinstance(props, dict):
                        body = json.dumps({k: "" for k in props})
                    else:
                        body = "{}"

            security = op.get("security", global_security)
            auth = PostmanAuthInfo(type="bearer" if security else "noauth")

            endpoints.append(
                PostmanEndpoint(
                    name=str(op.get("operationId") or op.get("summary") or f"{method.upper()} {path_tmpl}"),
                    method=method.upper(),
                    url=full_url,
                    raw_url=full_url,
                    headers=headers,
                    query_params=query_params,
                    path_params=path_params,
                    body=body,
                    body_mode=body_mode,
                    auth=auth,
                    description=str(op.get("description") or op.get("summary") or ""),
                )
            )

    return title, endpoints, rejected_servers


async def load_openapi_endpoints(
    source: str,
    *,
    guard: ScopeGuard,
    max_operations: int = DEFAULT_MAX_OPERATIONS,
    timeout_seconds: float = 10.0,
) -> tuple[str, list[PostmanEndpoint], list[str]]:
    """Load an OpenAPI v3 JSON spec from a local path or in-scope URL."""
    base_url_override: str | None = None
    if source.startswith(("http://", "https://")):
        if not _host_allowed(source, guard):
            raise ConfigError(
                f"Refusing to fetch OpenAPI specification from out-of-scope URL: {source!r}"
            )
        parsed = urlparse(source)
        base_url_override = f"{parsed.scheme}://{parsed.netloc}"
        async with httpx.AsyncClient(
            timeout=timeout_seconds,
            follow_redirects=False,  # SDR-004: never follow cross-host redirects
            trust_env=False,
            verify=True,
            headers={"User-Agent": USER_AGENT},
        ) as client:
            resp = await client.get(source)
            resp.raise_for_status()
            raw_bytes = resp.content
    else:
        path = Path(source)
        if not path.is_file():
            raise ConfigError(f"OpenAPI file not found: {source!r}")
        if path.stat().st_size > MAX_OPENAPI_BYTES:
            raise ConfigError(f"OpenAPI file exceeds {MAX_OPENAPI_BYTES} byte limit.")
        raw_bytes = path.read_bytes()

    if len(raw_bytes) > MAX_OPENAPI_BYTES:
        raise ConfigError(f"OpenAPI specification exceeds {MAX_OPENAPI_BYTES} byte limit.")

    try:
        spec = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigError(f"OpenAPI specification is not valid UTF-8 JSON (YAML is not supported in base install): {exc}") from exc

    return parse_openapi_json(
        spec,
        guard=guard,
        base_url_override=base_url_override,
        max_operations=max_operations,
    )
