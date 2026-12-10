"""Credential discovery and masking for the V5 logical sandbox.

This is a data-minimisation layer, not a kernel boundary.  It removes common
API-key shapes from the source that is executed and from the worker environment
so the sandboxed program cannot simply read or reflect the host's credentials.
A native extension that is already loaded can still bypass Python-level
filtering; the README states that limitation explicitly.
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass, field
from typing import Iterable, Mapping, MutableMapping

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("anthropic", re.compile(r"sk-ant-[A-Za-z0-9_-]{8,}")),
    ("openai", re.compile(r"sk-[A-Za-z0-9_-]{8,}")),
    ("github", re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}")),
    ("github_pat", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("google_api", re.compile(r"AIza[0-9A-Za-z_-]{20,}")),
    ("slack", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("stripe", re.compile(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}")),
)

_SENSITIVE_ENV = re.compile(
    r"(?:^|_)(?:API_?KEY|TOKEN|SECRET|PASSWORD|PRIVATE_?KEY|ACCESS_?KEY|"
    r"CLIENT_?SECRET|CREDENTIALS?)$",
    re.IGNORECASE,
)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:8]


@dataclass
class CredentialVault:
    """A redaction map that never exposes the underlying secret values."""

    _secrets: dict[str, str] = field(default_factory=dict, repr=False)
    labels: list[str] = field(default_factory=list)

    @property
    def masked_count(self) -> int:
        return len(self._secrets)

    @classmethod
    def from_environment(cls, environ: Mapping[str, str] | None = None) -> "CredentialVault":
        source = os.environ if environ is None else environ
        vault = cls()
        for name, value in source.items():
            if not isinstance(value, str) or len(value) < 4:
                continue
            label = None
            if _SENSITIVE_ENV.search(name):
                label = "env:" + name
            else:
                label = _pattern_label(value)
            if label is not None:
                vault._register(value, label)
        return vault

    def _register(self, secret: str, label: str) -> None:
        if secret not in self._secrets:
            self._secrets[secret] = f"[REDACTED:{label}:{_digest(secret)}]"
            self.labels.append(label)

    def add_secret(self, secret: str, label: str = "manual") -> None:
        if secret:
            self._register(secret, label)

    @classmethod
    def from_source(cls, text: str) -> "CredentialVault":
        return scan_text(text)

    def mask_text(self, text: str) -> str:
        """Discover and replace every credential shape in ``text``."""

        # Auto-discovery is intentional: callers should not have to remember to
        # run a separate scanner before masking source code.
        for label, pattern in _SECRET_PATTERNS:
            for match in pattern.finditer(text):
                self._register(match.group(0), label)
        masked = text
        for secret in sorted(self._secrets, key=len, reverse=True):
            if secret in masked:
                masked = masked.replace(secret, self._secrets[secret])
        return masked

    def scrub_environment(self, environ: MutableMapping[str, str] | None = None) -> int:
        """Replace secret values in a mutable environment mapping."""

        target = os.environ if environ is None else environ
        changed = 0
        for name, value in list(target.items()):
            if not isinstance(value, str):
                continue
            token = self._secrets.get(value)
            if token is None and _SENSITIVE_ENV.search(name) and len(value) >= 4:
                token = f"[REDACTED:env:{name}:{_digest(value)}]"
                self._register(value, "env:" + name)
            if token is not None and target.get(name) != token:
                target[name] = token
                changed += 1
        return changed

    def report(self) -> dict[str, object]:
        return {"credentials_masked": self.masked_count, "labels": sorted(set(self.labels))}


def _pattern_label(value: str) -> str | None:
    for label, pattern in _SECRET_PATTERNS:
        if pattern.fullmatch(value) or pattern.search(value):
            return label
    return None


def scan_text(text: str) -> CredentialVault:
    """Convenience helper for callers that only have source text."""

    vault = CredentialVault()
    for label, pattern in _SECRET_PATTERNS:
        for match in pattern.finditer(text):
            vault.add_secret(match.group(0), label)
    return vault


def merge(vaults: Iterable[CredentialVault]) -> CredentialVault:
    merged = CredentialVault()
    for vault in vaults:
        for secret, token in vault._secrets.items():
            merged._secrets.setdefault(secret, token)
        merged.labels.extend(vault.labels)
    return merged


__all__ = ["CredentialVault", "merge", "scan_text"]
