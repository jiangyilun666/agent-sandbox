# Changelog

All notable changes to `agent-sandbox` are recorded here. This project is
versioned as **V1 (1.0.0)**; this file intentionally starts at that single
release and keeps no earlier iteration records.

## [1.0.0] - 2026-12-19

### Current V1 capabilities

- **Logical policy layer for Python agent code**: AST gate, bytecode gate,
  import allowlist, memory VFS, `os.open` path allowlist, resource limits,
  wall-clock timeout and process cleanup, plus an observation-only audit hook.
- **Credential minimisation**: `CredentialVault` masks common API-key shapes
  in source and environment before execution and scrubs the worker
  environment.
- **Fail-closed degradation**: non-Linux hosts, or a failed optional Linux
  `unshare(2)` attempt, refuse to run unless `allow_degraded=True` (or
  `AGENT_SANDBOX_ALLOW_DEGRADED=1` / `--allow-degraded`) is explicitly set.
- **Policy from supply hints**: `load_policy_from_hint()` consumes the
  `sandbox_policy_hint` emitted by `agent-supply`; denials always win.
- **Attestation receipts**: `generate_attestation()` emits the
  `agent-sandbox.attestation/v5` JSON schema (schema identifier, not the
  component version) with code/policy hashes, static checks, execution
  outcome, audit summary, stdout/stderr hashes and an `agent-deal`
  `SandboxAttestationPredicate` payload. Receipts are unsigned evidence.
- **CLI**: `agent-sandbox run`, `attest` and `check` with `--allow-degraded`,
  path/import flags and JSON output.

### Honest limits

- Not a VM, not gVisor, not a kernel isolation boundary. There is no
  seccomp/BPF filter; hostile native code can call host syscalls directly.
- Namespaces are an optional Linux defence-in-depth attempt, not a guarantee.
- Audit events are observation only and bypassable by native code.
- Attestation receipts are unsigned; a verifier must decide whether a
  logical-only (`degraded`) run is acceptable for its threat model.
- Credential masking covers known shapes and environment variable names; it is
  not a general secret scanner.
