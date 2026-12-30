"""Tests for ScopeGuard, endpoint validation, and egress port parsing (SPEC-002)."""

from __future__ import annotations

import pytest

from offensive_ai.core.engagement_models import (
    EgressProbeResult,
    EngagementState,
    Finding,
    PivotEdge,
)
from offensive_ai.core.lateral_movement_planner import (
    ScopeGuard,
    parse_egress_ports,
    validate_egress_endpoint,
)
from offensive_ai.exceptions import ConfigError


def test_from_dict_validates_spec002_enums():
    with pytest.raises(ConfigError, match="credential_kind"):
        Finding.from_dict(
            {
                "finding_id": "f1",
                "source_tool": "scan_k8s",
                "target": "a.com",
                "severity": "high",
                "title": "x",
                "credential_kind": "invalid_kind",
            }
        )

    with pytest.raises(ConfigError, match="status"):
        PivotEdge.from_dict(
            {
                "edge_id": "e1",
                "source_target": "a.com",
                "dest_target": "b.com",
                "via_finding_id": "f1",
                "tool_name": "attack_k8s",
                "status": "bogus",
            }
        )

    with pytest.raises(ConfigError, match="credential_kind"):
        PivotEdge.from_dict(
            {
                "edge_id": "e1",
                "source_target": "a.com",
                "dest_target": "b.com",
                "via_finding_id": "f1",
                "tool_name": "attack_k8s",
                "credential_kind": "bogus",
            }
        )

    with pytest.raises(ConfigError, match="protocol"):
        EgressProbeResult.from_dict(
            {
                "probe_id": "p1",
                "pivot_target": "b.com",
                "validation_endpoint": "listener.example.com:443",
                "port": 443,
                "protocol": "icmp",
                "reachable": True,
            }
        )


def test_scope_guard_exact_match_only():
    guard = ScopeGuard(frozenset({"api.example.com", "10.0.0.5"}))
    assert guard.is_in_scope("api.example.com")
    assert guard.is_in_scope("10.0.0.5")
    assert not guard.is_in_scope("sub.api.example.com")
    assert not guard.is_in_scope("10.0.0.6")
    assert not guard.is_in_scope("api.example.com:443")
    assert not guard.is_in_scope("*")


def test_scope_guard_validation_endpoint_immutable():
    guard = ScopeGuard(frozenset({"a.com"}), validation_endpoint="listener.example.com:443")
    assert guard.is_declared_validation_endpoint("listener.example.com:443")
    assert not guard.is_declared_validation_endpoint("other.example.com:443")
    assert not guard.is_declared_validation_endpoint("a.com")
    assert not guard.is_declared_validation_endpoint(None)


def test_validate_egress_endpoint_strict_literal():
    assert validate_egress_endpoint("validator.internal:8443") == ("validator.internal", 8443)
    assert validate_egress_endpoint("10.1.2.3:443") == ("10.1.2.3", 443)
    assert validate_egress_endpoint("[::1]:443") == ("::1", 443)

    for bad in [
        "",
        "https://validator.internal:443",
        "user:pass@validator.internal:443",
        "validator.internal:443/path",
        "validator.internal:443?x=1",
        "validator.internal",
        "validator.internal:99999",
        "validator.internal:0",
        "validator.internal:abc",
    ]:
        with pytest.raises(ConfigError):
            validate_egress_endpoint(bad)


def test_parse_egress_ports_dedup_and_cap():
    assert parse_egress_ports("80, 443, 80, 53, 22") == [80, 443, 53, 22]
    many = ",".join(str(p) for p in range(1, 40))
    assert len(parse_egress_ports(many)) == 25

    for bad in ["", "abc", "0", "70000", ",,,"]:
        with pytest.raises(ConfigError):
            parse_egress_ports(bad)


def test_engagement_state_enforces_hard_ceilings():
    state = EngagementState.new(
        goal="test",
        targets=["a.com"],
        max_pivot_hops=999,
        egress_ports=list(range(1, 60)),
    )
    assert state.max_pivot_hops == 10
    assert len(state.egress_ports) == 25
