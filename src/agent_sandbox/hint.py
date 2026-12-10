"""Load an ``agent-supply`` ``sandbox_policy_hint`` into a ``SandboxPolicy``.

The hint is the producer-side contract emitted by
``agent_supply.models.SandboxPolicyHint``.  This module is the consumer side:
it validates the hint strictly (unknown fields, types and capabilities fail
closed) and maps it to the fields the logical sandbox can actually enforce.

Path mapping is deliberately simple: hint paths are virtual paths. Relative
paths are rooted at ``/workspace``; glob patterns are reduced to their
non-glob parent directory because the in-memory VFS performs prefix checks,
not glob matching.
"""

from __future__ import annotations

import copy
import json
import posixpath
from collections.abc import Mapping
from typing import Any

from .policy import SandboxPolicy, normalise_virtual_path

__all__ = ["load_policy_from_hint"]

_HINT_FIELDS = frozenset(
    {"version", "source", "filesystem", "network", "shell", "denied_capabilities"}
)
_FILESYSTEM_FIELDS = frozenset({"read_only", "write"})
_NETWORK_FIELDS = frozenset({"enabled"})
_SHELL_FIELDS = frozenset({"enabled"})
_CAPABILITIES = frozenset({"shell", "network", "file_read", "file_write"})


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key in policy hint: {key!r}")
        result[key] = value
    return result


def _decode_hint(value: str | bytes | Mapping[str, Any]) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        return value
    if isinstance(value, (bytes, bytearray)):
        try:
            value = bytes(value).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"policy hint is not valid UTF-8: {exc}") from exc
    if isinstance(value, str):
        try:
            decoded = json.loads(value, object_pairs_hook=_no_duplicate_keys)
        except json.JSONDecodeError as exc:
            raise ValueError(f"policy hint is not valid JSON: {exc}") from exc
        if not isinstance(decoded, Mapping):
            raise ValueError("policy hint root must be a JSON object")
        return decoded
    raise TypeError("hint_json must be a JSON string, bytes, or mapping")


def _require_mapping(data: Mapping[str, Any], field: str) -> Mapping[str, Any]:
    value = data.get(field)
    if not isinstance(value, Mapping):
        raise ValueError(f"policy hint {field!r} must be an object")
    unknown = set(value) - (
        _FILESYSTEM_FIELDS
        if field == "filesystem"
        else _NETWORK_FIELDS
        if field == "network"
        else _SHELL_FIELDS
    )
    if unknown:
        raise ValueError(f"policy hint {field!r} has unknown fields: {sorted(unknown)}")
    return value


def _bool_field(data: Mapping[str, Any], field: str) -> bool:
    value = data.get("enabled")
    if isinstance(value, bool):
        return value
    raise ValueError(f"policy hint {field}.enabled must be a boolean")


def _path_list(value: Any, field: str) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ValueError(f"policy hint {field} must be a list of strings")
    return [_virtual_root(item) for item in value]


def _virtual_root(raw: str) -> str:
    """Map a hint path to the VFS prefix the sandbox can check."""
    if not raw or raw != raw.strip():
        raise ValueError(
            "policy hint paths must be non-empty strings without surrounding whitespace"
        )
    path = raw.replace("\\", "/")
    first = min(
        (index for char in "*?[" if (index := path.find(char)) >= 0),
        default=-1,
    )
    if first >= 0:
        prefix = path[:first]
        path = prefix.rstrip("/") if prefix.endswith("/") else posixpath.dirname(prefix)
        if not path:
            path = "/workspace"
    if not path.startswith("/"):
        path = "/workspace/" + path
    return normalise_virtual_path(path)


def load_policy_from_hint(
    hint_json: str | bytes | Mapping[str, Any],
    *,
    base_policy: SandboxPolicy | None = None,
    initial_files: Mapping[str, str | bytes] | None = None,
    allow_degraded: bool | None = None,
) -> SandboxPolicy:
    """Validate an agent-supply hint and apply it to a logical ``SandboxPolicy``.

    The hint itself is not a capability grant: it only narrows policy.  A caller
    that needs imports must pass a ``base_policy`` with ``allowed_imports`` set;
    the hint never adds an import root.  ``file_read``/``file_write`` denials
    clear the corresponding path lists, and ``network``/``shell`` denials win
    over an ``enabled: true`` hint.

    Raises:
        ValueError: malformed hint, unknown/missing fields, unknown capability,
            duplicate JSON keys, or invalid paths.
    """
    data = _decode_hint(hint_json)
    if set(data) != _HINT_FIELDS:
        missing = sorted(_HINT_FIELDS - set(data))
        unknown = sorted(set(data) - _HINT_FIELDS)
        raise ValueError(f"policy hint fields mismatch: missing={missing} unknown={unknown}")
    version = data["version"]
    if isinstance(version, bool) or version != 1:
        raise ValueError("policy hint version must be 1")
    if not isinstance(data["source"], str) or not data["source"]:
        raise ValueError("policy hint source must be a non-empty string")

    filesystem = _require_mapping(data, "filesystem")
    if set(filesystem) != _FILESYSTEM_FIELDS:
        raise ValueError("policy hint filesystem must have read_only and write")
    network = _require_mapping(data, "network")
    shell = _require_mapping(data, "shell")
    if set(network) != _NETWORK_FIELDS or set(shell) != _SHELL_FIELDS:
        raise ValueError("policy hint network/shell must have enabled")
    network_enabled = _bool_field(network, "network")
    shell_enabled = _bool_field(shell, "shell")

    denied_raw = data["denied_capabilities"]
    if not isinstance(denied_raw, list) or any(not isinstance(item, str) for item in denied_raw):
        raise ValueError("policy hint denied_capabilities must be a list of strings")
    denied = tuple(denied_raw)
    if len(set(denied)) != len(denied):
        raise ValueError("policy hint denied_capabilities must be unique")
    unknown_caps = sorted(set(denied) - _CAPABILITIES)
    if unknown_caps:
        raise ValueError(f"policy hint has unknown denied capabilities: {unknown_caps}")

    read_paths = _path_list(filesystem["read_only"], "filesystem.read_only")
    write_paths = _path_list(filesystem["write"], "filesystem.write")
    if "file_read" in denied:
        read_paths = []
    if "file_write" in denied:
        write_paths = []
    if "network" in denied:
        network_enabled = False
    if "shell" in denied:
        shell_enabled = False

    policy = copy.deepcopy(base_policy) if base_policy is not None else SandboxPolicy()
    policy.allowed_read_paths = read_paths
    policy.allowed_write_paths = write_paths
    policy.allow_network = network_enabled
    policy.allow_shell = shell_enabled
    if allow_degraded is not None:
        policy.allow_degraded = allow_degraded
    if initial_files:
        merged = dict(policy.initial_files)
        for raw_path, content in initial_files.items():
            if not isinstance(raw_path, str):
                raise ValueError("initial_files keys must be strings")
            virtual_path = raw_path if raw_path.startswith("/") else "/workspace/" + raw_path
            normalised = normalise_virtual_path(virtual_path)
            if isinstance(content, str):
                merged[normalised] = content.encode("utf-8")
            elif isinstance(content, bytes):
                merged[normalised] = content
            else:
                raise TypeError("initial_files values must be str or bytes")
        policy.initial_files = merged
    return policy
