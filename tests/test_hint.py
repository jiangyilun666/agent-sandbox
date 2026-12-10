"""Cross-component tests: agent-supply hint -> agent-sandbox policy."""

from __future__ import annotations

import copy
import json

import pytest

from agent_sandbox import SandboxPolicy, load_policy_from_hint, run


def _hint(**overrides):
    hint = {
        "version": 1,
        "source": "manifest+ast",
        "filesystem": {
            "read_only": ["config/*.json"],
            "write": ["out/*.txt"],
        },
        "network": {"enabled": False},
        "shell": {"enabled": False},
        "denied_capabilities": [],
    }
    hint.update(overrides)
    return hint


def test_hint_maps_paths_and_flags() -> None:
    policy = load_policy_from_hint(_hint(), allow_degraded=True)
    assert policy.allowed_read_paths == ["/workspace/config"]
    assert policy.allowed_write_paths == ["/workspace/out"]
    assert policy.allow_network is False
    assert policy.allow_shell is False
    assert policy.allow_degraded is True


def test_hint_narrows_but_does_not_widen_base_policy() -> None:
    base = SandboxPolicy(
        allowed_imports=["json"],
        initial_files={"/workspace/keep.txt": b"keep"},
        allow_degraded=True,
    )
    policy = load_policy_from_hint(
        _hint(filesystem={"read_only": ["config.json"], "write": []}),
        base_policy=base,
        initial_files={"config.json": b"{}"},
    )
    assert policy.allowed_imports == ["json"]
    assert policy.allowed_read_paths == ["/workspace/config.json"]
    assert policy.allowed_write_paths == []
    assert policy.initial_files["/workspace/keep.txt"] == b"keep"
    assert policy.initial_files["/workspace/config.json"] == b"{}"
    assert base.allowed_read_paths == ["/workspace", "/tmp"]  # deep copy


def test_denied_capabilities_win_over_enabled_flags() -> None:
    hint = _hint(
        network={"enabled": True},
        shell={"enabled": True},
        denied_capabilities=["network", "shell", "file_write", "file_read"],
    )
    policy = load_policy_from_hint(hint)
    assert policy.allow_network is False
    assert policy.allow_shell is False
    assert policy.allowed_read_paths == []
    assert policy.allowed_write_paths == []


def test_execution_uses_the_hint_read_root() -> None:
    hint = _hint(
        filesystem={"read_only": ["config.json"], "write": []},
        denied_capabilities=[],
    )
    policy = load_policy_from_hint(
        hint,
        allow_degraded=True,
        initial_files={"/workspace/config.json": b'{"scale": 2}'},
    )
    result = run(
        'with open("/workspace/config.json", "r", encoding="utf-8") as f:\n'
        "    assert f.read() == '{\"scale\": 2}'\n"
        'print("read-ok")\n',
        policy,
    )
    assert result.success is True
    assert "read-ok" in result.stdout


def test_hint_accepts_json_text_and_bytes() -> None:
    text = json.dumps(_hint())
    assert load_policy_from_hint(text).allowed_read_paths == ["/workspace/config"]
    assert load_policy_from_hint(text.encode()).allowed_read_paths == ["/workspace/config"]


@pytest.mark.parametrize(
    "mutate",
    [
        lambda hint: hint.__setitem__("version", 2),
        lambda hint: hint.__setitem__("source", ""),
        lambda hint: hint.__setitem__("extra", True),
        lambda hint: hint.__setitem__("filesystem", {"read_only": []}),
        lambda hint: hint.__setitem__("network", {"enabled": 1}),
        lambda hint: hint.__setitem__("shell", {"enabled": "no"}),
        lambda hint: hint.__setitem__("denied_capabilities", ["unknown"]),
        lambda hint: hint.__setitem__("denied_capabilities", ["network", "network"]),
        lambda hint: hint.__setitem__("denied_capabilities", "network"),
        lambda hint: hint.__setitem__("filesystem", {"read_only": ["x", 1], "write": []}),
    ],
)
def test_malformed_hints_fail_closed(mutate) -> None:
    hint = copy.deepcopy(_hint())
    mutate(hint)
    with pytest.raises((ValueError, TypeError)):
        load_policy_from_hint(hint)


def test_bad_json_and_duplicate_keys_fail() -> None:
    with pytest.raises(ValueError, match="not valid JSON"):
        load_policy_from_hint("{")
    with pytest.raises(ValueError, match="duplicate"):
        load_policy_from_hint('{"version":1,"version":1}')
    with pytest.raises(TypeError, match="hint_json"):
        load_policy_from_hint(42)  # type: ignore[arg-type]
