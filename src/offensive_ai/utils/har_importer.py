"""
Offline HAR importer for authorized captures (SPEC-007 / AC-6 / DF-6 / DF-7).

Parses ``log.entries[]`` purely offline (zero network imports or outbound requests),
skips out-of-scope entries against ``ScopeGuard``, redacts headers/query/bodies via
``HttpEvidenceRecorder``, persists rows to ``http_evidence`` with ``origin='har_import'``,
and seeds global Asset Graph ``host`` / ``endpoint`` nodes.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..core.dual_graph_store import DualGraphStore
from ..core.egress_governor import _host_in_scope
from ..core.http_evidence_recorder import HttpEvidenceRecorder, redact_url
from ..core.lateral_movement_planner import ScopeGuard
from ..exceptions import ConfigError

#: Maximum HAR input file size accepted (DF-7: 25 MB).
MAX_HAR_FILE_BYTES = 25 * 1024 * 1024


@dataclass
class HarImportSummary:
    """Counts produced by ``import_har_file()``."""

    imported: int = 0
    skipped_out_of_scope: int = 0
    skipped_invalid: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "imported": self.imported,
            "skipped_out_of_scope": self.skipped_out_of_scope,
            "skipped_invalid": self.skipped_invalid,
        }


def _headers_list_to_dict(raw_headers: Any) -> dict[str, str]:
    if not isinstance(raw_headers, list):
        return {}
    out: dict[str, str] = {}
    for item in raw_headers:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            out[item["name"]] = str(item.get("value", ""))
    return out


def import_har_file(
    har_path: Path | str,
    *,
    engagement_id: str,
    guard: ScopeGuard,
    store: DualGraphStore,
    extra_secrets: tuple[str, ...] = (),
) -> HarImportSummary:
    """Import in-scope entries from a local ``.har`` file into SQLite purely offline."""
    path = Path(har_path)
    if path.is_symlink():
        raise ConfigError(f"Refusing to import symlink HAR path: {path}")
    if not path.exists() or not path.is_file():
        raise ConfigError(f"HAR file not found or not a regular file: {path}")
    if path.stat().st_size > MAX_HAR_FILE_BYTES:
        raise ConfigError(
            f"HAR file {path} exceeds maximum size of {MAX_HAR_FILE_BYTES} bytes."
        )

    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Failed to parse HAR JSON at {path}: {exc}") from exc

    entries = payload.get("log", {}).get("entries") if isinstance(payload, dict) else None
    if not isinstance(entries, list):
        raise ConfigError(f"Invalid HAR file {path}: expected log.entries list.")

    recorder = HttpEvidenceRecorder(store, engagement_id=engagement_id, extra_secrets=extra_secrets)
    summary = HarImportSummary()

    for entry in entries:
        if not isinstance(entry, dict):
            summary.skipped_invalid += 1
            continue
        req = entry.get("request")
        resp = entry.get("response") or {}
        if not isinstance(req, dict):
            summary.skipped_invalid += 1
            continue
        url = req.get("url")
        method = req.get("method")
        if not isinstance(url, str) or not url.startswith(("http://", "https://")) or not isinstance(method, str):
            summary.skipped_invalid += 1
            continue

        host = (urlparse(url).hostname or "").lower()
        if not host or not _host_in_scope(host, guard):
            summary.skipped_out_of_scope += 1
            continue

        post_data = req.get("postData") or {}
        req_body = post_data.get("text") if isinstance(post_data, dict) else None
        content = resp.get("content") if isinstance(resp, dict) else None
        resp_body = content.get("text") if isinstance(content, dict) else None
        status_code = resp.get("status") if isinstance(resp, dict) else None
        time_ms = entry.get("time")

        record = recorder.build_record(
            method=method,
            url=url,
            request_headers=_headers_list_to_dict(req.get("headers")),
            request_body=req_body if isinstance(req_body, str) else None,
            status_code=int(status_code) if isinstance(status_code, int) else None,
            response_headers=_headers_list_to_dict(resp.get("headers") if isinstance(resp, dict) else None),
            response_body=resp_body if isinstance(resp_body, str) else None,
            duration_ms=float(time_ms) if isinstance(time_ms, (int, float)) else None,
            source_tool="har_import",
            origin="har_import",
        )
        recorder.record_sync(record)
        safe_url = redact_url(url, extra_secrets=extra_secrets)
        store.upsert_har_endpoint_asset(method=method, url=safe_url, extra_secrets=extra_secrets)
        summary.imported += 1

    return summary
