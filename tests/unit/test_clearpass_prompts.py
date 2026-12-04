"""Smoke tests for ClearPass guided prompts registration."""

from __future__ import annotations

import inspect
import re
from unittest.mock import MagicMock

import pytest

pytestmark = pytest.mark.unit

EXPECTED_PROMPTS = {
    "clearpass_cert_expiry_audit",
    "clearpass_cert_rollout",
    "clearpass_cluster_health",
    "clearpass_troubleshoot_endpoint",
    "clearpass_auth_failure_triage",
    "clearpass_onboard_network_device",
    "clearpass_admin_security_review",
    "clearpass_endpoint_db_analysis",
}

WRITE_PROMPTS = {"clearpass_cert_rollout", "clearpass_onboard_network_device"}


def _capture_register():
    """Run register(mcp) against a fake MCP and return {name: fn} captured."""
    from hpe_networking_mcp.platforms.clearpass.tools import prompts

    captured: dict[str, callable] = {}

    def fake_prompt(fn):
        captured[fn.__name__] = fn
        return fn

    fake_mcp = MagicMock()
    fake_mcp.prompt = fake_prompt
    prompts.register(fake_mcp)
    return captured


def _render(fn) -> str:
    kwargs = {}
    for name, param in inspect.signature(fn).parameters.items():
        if param.default is inspect.Parameter.empty:
            kwargs[name] = "x"
    return fn(**kwargs)


def test_register_attaches_all_eight_prompts():
    captured = _capture_register()
    assert set(captured.keys()) == EXPECTED_PROMPTS, sorted(captured.keys())


@pytest.mark.parametrize("prompt_name", sorted(EXPECTED_PROMPTS))
def test_each_prompt_returns_nonempty_summary_string(prompt_name: str):
    result = _render(_capture_register()[prompt_name])
    assert isinstance(result, str)
    assert result.strip()
    assert "Summarize" in result


@pytest.mark.parametrize("prompt_name", sorted(EXPECTED_PROMPTS))
def test_prompts_only_reference_registered_clearpass_tools(prompt_name: str):
    """Every `clearpass_*` tool a prompt names must exist in the ClearPass TOOLS map."""
    from hpe_networking_mcp.platforms.clearpass import TOOLS

    known = {name for names in TOOLS.values() for name in names}
    body = _render(_capture_register()[prompt_name])
    referenced = set(re.findall(r"`(clearpass_[a-z_]+)`", body))
    unknown = referenced - known - EXPECTED_PROMPTS
    assert not unknown, f"{prompt_name} references unknown tools: {sorted(unknown)}"


@pytest.mark.parametrize("prompt_name", sorted(WRITE_PROMPTS))
def test_write_prompts_call_out_write_gate(prompt_name: str):
    body = _render(_capture_register()[prompt_name])
    assert "ENABLE_CLEARPASS_WRITE_TOOLS" in body
    assert "confirm" in body.lower()


def test_auth_failure_triage_uses_username_filter():
    body = _capture_register()["clearpass_auth_failure_triage"](username="alice")
    assert '{"username":"alice"}' in body


def test_auth_failure_triage_uses_nas_filter():
    body = _capture_register()["clearpass_auth_failure_triage"](nas_ip="10.1.1.1")
    assert '{"nasipaddress":"10.1.1.1"}' in body


def test_endpoint_db_analysis_flags_disabled_cleanup():
    body = _capture_register()["clearpass_endpoint_db_analysis"]()
    for param in (
        "KnownEndpointsCleanupInterval",
        "UnknownEndpointsCleanupInterval",
        "ProfiledUnknownEndpointsCleanupInterval",
        "ProfiledKnownEndpointsCleanupOption",
    ):
        assert param in body
    assert "DISABLED" in body
    assert "calculate_count=true" in body
