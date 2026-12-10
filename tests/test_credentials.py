from __future__ import annotations

from agent_sandbox.credentials import CredentialVault, merge, scan_text


def test_from_environment_masks_sensitive_values() -> None:
    env = {
        "OPENAI_API_KEY": "sk-proj-1234567890abcdef",
        "ANTHROPIC_API_KEY": "sk-ant-1234567890abcdef",
        "AWS_ACCESS_KEY_ID": "AKIAABCDEFGHIJKLMNOP",
        "NORMAL_VALUE": "hello",
    }
    vault = CredentialVault.from_environment(env)
    assert vault.masked_count == 3
    masked = vault.mask_text("sk-proj-1234567890abcdef")
    assert "sk-proj" not in masked
    assert "REDACTED" in masked
    assert "NORMAL_VALUE" not in vault.labels


def test_scrub_environment_rewrites_values() -> None:
    vault = CredentialVault()
    env = {"OPENAI_API_KEY": "sk-proj-1234567890abcdef", "PATH": "/bin"}
    changed = vault.scrub_environment(env)
    assert changed == 1
    assert "sk-proj" not in env["OPENAI_API_KEY"]
    assert env["PATH"] == "/bin"


def test_scan_text_finds_multiple_patterns() -> None:
    text = (
        "openai = 'sk-proj-1234567890abcdef'\n"
        "github = 'ghp_1234567890abcdefghijklmnop'\n"
        "aws = 'AKIAABCDEFGHIJKLMNOP'\n"
    )
    vault = scan_text(text)
    assert vault.masked_count == 3
    masked = vault.mask_text(text)
    assert "sk-proj" not in masked
    assert "ghp_" not in masked
    assert "AKIA" not in masked


def test_add_and_merge_and_report() -> None:
    first = CredentialVault()
    first.add_secret("sk-proj-abcdefghijklmnop", "manual")
    second = CredentialVault()
    second.add_secret("ghp_1234567890abcdefghijklmnop", "github")
    merged = merge([first, second])
    assert merged.masked_count == 2
    report = merged.report()
    assert report["credentials_masked"] == 2
    assert isinstance(report["labels"], list)


def test_normal_text_and_repeat_masking() -> None:
    vault = CredentialVault()
    vault.add_secret("sk-proj-abcdefghijklmnop", "test")
    assert vault.mask_text("nothing here") == "nothing here"
    once = vault.mask_text("sk-proj-abcdefghijklmnop twice sk-proj-abcdefghijklmnop")
    assert "sk-proj" not in once
    assert once.count("REDACTED") == 2


def test_mask_text_auto_discovers_secret() -> None:
    vault = CredentialVault()
    masked = vault.mask_text("key='sk-proj-abcdefghijklmnop'")
    assert "sk-proj" not in masked
    assert "REDACTED" in masked
    assert vault.masked_count == 1


def test_from_source_alias() -> None:
    vault = CredentialVault.from_source("AKIAABCDEFGHIJKLMNOP")
    assert vault.masked_count == 1
