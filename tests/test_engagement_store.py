"""Tests for EngagementStore: persistence, resume, and input-validation security controls."""

from __future__ import annotations

import stat

import pytest

from offensive_ai.core.engagement_models import EngagementState
from offensive_ai.core.engagement_store import EngagementStore
from offensive_ai.exceptions import ConfigError


@pytest.fixture
def store(tmp_path):
    return EngagementStore(base_dir=tmp_path / "engagements")


class TestEngagementStoreSaveLoad:
    def test_save_then_load_round_trip(self, store):
        state = EngagementState.new(goal="assess", targets=["example.com"], authorized=True)

        path = store.save(state)
        loaded = store.load(state.engagement_id)

        assert path.is_file()
        assert loaded.engagement_id == state.engagement_id
        assert loaded.goal == "assess"
        assert loaded.scope.targets == ["example.com"]

    def test_saved_file_has_owner_only_permissions(self, store):
        state = EngagementState.new(goal="g", targets=["t"])
        path = store.save(state)

        mode = stat.S_IMODE(path.stat().st_mode)
        assert mode == stat.S_IRUSR | stat.S_IWUSR

    def test_list_ids_returns_saved_engagements(self, store):
        s1 = EngagementState.new(goal="g1", targets=["t1"])
        s2 = EngagementState.new(goal="g2", targets=["t2"])
        store.save(s1)
        store.save(s2)

        ids = store.list_ids()

        assert set(ids) == {s1.engagement_id, s2.engagement_id}

    def test_delete_removes_file(self, store):
        state = EngagementState.new(goal="g", targets=["t"])
        store.save(state)

        store.delete(state.engagement_id)

        assert not store.exists(state.engagement_id)


class TestEngagementStoreValidation:
    def test_load_missing_engagement_raises_config_error(self, store):
        with pytest.raises(ConfigError):
            store.load("a" * 32)

    def test_load_rejects_path_traversal_style_id(self, store):
        with pytest.raises(ConfigError):
            store.load("../../../etc/passwd")

    def test_load_rejects_oversized_file(self, store, monkeypatch):
        state = EngagementState.new(goal="g", targets=["t"])
        store.save(state)
        monkeypatch.setattr(
            "offensive_ai.core.engagement_store._MAX_FILE_SIZE_BYTES", 1  # force any real file to exceed it
        )

        with pytest.raises(ConfigError):
            store.load(state.engagement_id)
