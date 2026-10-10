"""
Local JSON persistence for engagement state (SPEC-001).

Security notes (see spec Security Requirements):
- Engagement files are retained indefinitely by design — they are the engagement's
  audit trail. There is no automatic TTL/deletion; ``delete()`` exists only for
  deliberate, operator-invoked cleanup and is never called automatically.
- Files/directories are created with restrictive permissions (0600/0700).
- ``load()`` rejects files above a size ceiling and engagement IDs that do not match
  the expected ``uuid4().hex`` shape, to avoid path traversal and unbounded memory use.
"""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

from ..exceptions import ConfigError
from .engagement_models import EngagementState

#: ``uuid.uuid4().hex`` shape — anything else is rejected before touching the filesystem.
_ENGAGEMENT_ID_RE = re.compile(r"^[a-f0-9]{32}$")

#: Refuse to load an engagement file larger than this (Security Requirements > Input Validation).
_MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024

_DEFAULT_BASE_DIR = Path.home() / ".offensive_ai" / "engagements"


class EngagementStore:
    """Reads/writes ``EngagementState`` to ``<base_dir>/<engagement_id>.json``."""

    def __init__(self, base_dir: Path | str | None = None) -> None:
        env_dir = os.getenv("OFFENSIVE_AI_ENGAGEMENT_DIR")
        self.base_dir = Path(base_dir or env_dir or _DEFAULT_BASE_DIR)

    def _ensure_base_dir(self) -> None:
        self.base_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.base_dir, stat.S_IRWXU)  # 0700 — owner-only
        except OSError:
            pass  # best-effort on platforms/filesystems that don't support chmod

    def _validate_id(self, engagement_id: str) -> None:
        if not _ENGAGEMENT_ID_RE.match(engagement_id):
            raise ConfigError(
                f"Invalid engagement ID {engagement_id!r} — expected a 32-char hex string."
            )

    def _path_for(self, engagement_id: str) -> Path:
        self._validate_id(engagement_id)
        return self.base_dir / f"{engagement_id}.json"

    def save(self, state: EngagementState) -> Path:
        """Persist *state*, overwriting any prior save for the same engagement ID."""
        self._ensure_base_dir()
        state.touch()
        path = self._path_for(state.engagement_id)
        path.write_text(json.dumps(state.to_dict(), indent=2, default=str))
        try:
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)  # 0600 — owner-only
        except OSError:
            pass
        return path

    def load(self, engagement_id: str) -> EngagementState:
        """Load a previously saved engagement. Raises ``ConfigError`` if missing/invalid/oversized."""
        path = self._path_for(engagement_id)
        if not path.is_file():
            raise ConfigError(f"No saved engagement found with ID {engagement_id!r} at {path}.")
        if path.stat().st_size > _MAX_FILE_SIZE_BYTES:
            raise ConfigError(
                f"Engagement file {path} exceeds the {_MAX_FILE_SIZE_BYTES} byte size limit — refusing to load."
            )
        try:
            data = json.loads(path.read_text())
        except json.JSONDecodeError as exc:
            raise ConfigError(f"Engagement file {path} is not valid JSON: {exc}") from exc
        return EngagementState.from_dict(data)

    def exists(self, engagement_id: str) -> bool:
        try:
            return self._path_for(engagement_id).is_file()
        except ConfigError:
            return False

    def list_ids(self) -> list[str]:
        """List engagement IDs with a saved state file, newest first."""
        if not self.base_dir.is_dir():
            return []
        files = sorted(self.base_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        return [p.stem for p in files if _ENGAGEMENT_ID_RE.match(p.stem)]

    def delete(self, engagement_id: str) -> None:
        """Explicit, operator-invoked deletion. Never called automatically by the orchestrator."""
        path = self._path_for(engagement_id)
        path.unlink(missing_ok=True)
