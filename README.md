# Agent Logical Sandbox & Policy Attestation Engine

[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/jiangyilun666/agent-sandbox/badge)](https://scorecard.dev/viewer/?uri=github.com/jiangyilun666/agent-sandbox)


**中文说明：[README.zh-CN.md](README.zh-CN.md)**

**V1 (1.0.0) — policy enforcement and evidence production, not kernel isolation.**

> **This is NOT a VM, NOT gVisor, and NOT a kernel-level isolation boundary.**

## Non-goals

- **Not a VM, container runtime, or gVisor/Firecracker replacement.**
- **Not a kernel-level syscall filter.** There is no seccomp/BPF enforcement.
- **Not a defense against malicious native extensions** or host-kernel bugs.
- **Not a credential store or network proxy.** It masks credentials and records
  policy decisions; it does not manage secrets or route traffic.

> ## ⚠️ Read this first
>
> **This module is NOT a kernel-level isolation boundary and does not replace a
> virtual machine.**
>
> Pure Python cannot stop a malicious native extension that is already loaded
> into the process, nor can it safely enforce a host syscall policy. There is
> **no seccomp/BPF filter** in V1. A process with arbitrary native code can call
> `openat(2)`, `execve(2)`, `fork(2)` or `connect(2)` directly and bypass every
> Python-level control in this package.
>
> Use gVisor, Firecracker, a container with a hardened runtime, or a separate
> machine when the code is genuinely hostile. V1 is the **policy and evidence
> layer** that wraps a logical execution with AST/bytecode checks, a memory
> VFS, credential minimisation, quotas, fail-closed degradation and a standard
> JSON attestation receipt.

## Why V1 exists

A kernel sandbox with hand-written seccomp-BPF and namespaces is the wrong
positioning for a pure-Python package: it can neither provide a complete kernel
boundary nor be honest about that limit. V1 deliberately does not claim kernel
isolation; it is positioned as a policy and evidence layer instead.

The useful product is:

1. **Policy enforcement** — what the Python program may import, which
   attributes it may touch, which virtual files it may read/write, and whether
   degraded execution was authorised.
2. **Attestation** — a standard JSON record of the code hash, policy hash,
   static checks, execution outcome, audit observations and violations.
3. **Data minimisation** — credentials found in source or the environment are
   masked before the logical program runs.

## What V1 enforces (Python-level)

| Layer | What it actually does |
| --- | --- |
| AST gate | Denies `eval`/`exec`/`compile`, `__import__`, dangerous attributes, relative/star imports, environment-dumping names, ctypes internals |
| Bytecode gate | Recursively scans `co_code` + nested code objects for `IMPORT_NAME`, `IMPORT_FROM`, dangerous `LOAD_ATTR`, forbidden globals |
| Import allowlist | Imports are denied by default; only explicit `allowed_imports` roots are imported and hard-dangerous modules stay blocked |
| Memory VFS | `open`, `io.open`, `pathlib.Path.open`, `os.open`, `os.stat`, `listdir`, `rename`, etc. are redirected into dictionaries/`BytesIO`; no host file is created |
| `os.open` path allowlist | `os.open` is denied unless the normalised virtual path is under `allowed_os_open_paths`; empty means deny all |
| CredentialVault | Common API-key shapes in source/environment are replaced with stable redaction tokens before execution; the worker environment is scrubbed |
| Fail-closed degradation | A non-Linux host, or a failed optional Linux namespace attempt, raises `SandboxDegradedError` unless `allow_degraded=True` was explicitly authorised |
| Resource limits | POSIX `RLIMIT_AS`/`CPU`/`NOFILE`/`CORE`/`FSIZE`; Windows Job Object; wall-clock timeout; process-group cleanup |
| Audit hook | **Observation only** — records `ctypes.*`, imports, `os.system`, `os.fork`, `socket.__new__`, etc. for the receipt. It is not treated as a security boundary and is trivially bypassable by native code |

## What V1 does not enforce

- **No seccomp.** There is no hand-written BPF filter or `PR_SET_SECCOMP` path.
- **No kernel namespace guarantee.** V1 can *attempt* `unshare(2)` on Linux as
  defence in depth. If that call fails, execution is blocked unless degraded
  mode was explicitly authorised. It is still not a VM.
- **No host syscall interception.** `HOST_SYSCALL_DENYLIST = {"openat",
  "openat2"}` is policy/attestation metadata. CPython cannot intercept those
  syscalls for arbitrary native code; the receipt states this explicitly.
- **No protection from malicious native extensions.** Memory-corruption exploits,
  kernel bugs, already-open host fds and direct syscalls are out of scope.
- **No shell guarantee.** `allow_shell` is retained for source compatibility
  and emits a warning. It is not a security boundary.

## Consuming an agent-supply policy hint

`agent_sandbox.load_policy_from_hint()` accepts the `sandbox_policy_hint` object
emitted by `agent-supply` (JSON text, bytes, or a mapping) and narrows a
`SandboxPolicy`:

```python
from agent_sandbox import SandboxPolicy, load_policy_from_hint

policy = load_policy_from_hint(
    hint_json,
    base_policy=SandboxPolicy(allowed_imports=["json"], allow_degraded=True),
    initial_files={"/workspace/config.json": b"{}"},
)
```

Mapping rules:

- `filesystem.read_only` / `filesystem.write` become `allowed_read_paths` /
  `allowed_write_paths`; relative paths are rooted at `/workspace`, and glob
  patterns are reduced to their non-glob parent because the VFS performs prefix
  checks, not glob matching.
- `network.enabled` and `shell.enabled` set the corresponding policy flags.
- A capability in `denied_capabilities` clears the matching paths or forces the
  network/shell flag off. Denials always win over an `enabled: true` hint.
- The hint never adds import permissions; pass a `base_policy` for imports and
  resource limits. Unknown fields, capabilities, duplicate JSON keys, and invalid
  paths fail closed with `ValueError`.

## Architecture

```text
untrusted Python source
  │
  ├─ CredentialVault.scan/mask (source + environment)
  ├─ AST gate
  ├─ bytecode gate
  ├─ policy validation
  └─ disposable worker
       ├─ optional unshare(2) mitigation ── failure? ──> fail closed
       ├─ process group / Job Object + rlimits
       ├─ memory VFS + os.open allowlist
       ├─ observation-only AuditGuard
       └─ result + audit events + redaction count
  │
  └─ Attestation receipt (JSON)
```

## CredentialVault

`CredentialVault` recognises common credential shapes:

- OpenAI `sk-...`
- Anthropic `sk-ant-...`
- GitHub `ghp_...`, `github_pat_...`
- AWS `AKIA...`
- Google `AIza...`
- Slack/Stripe keys
- environment names matching `*_API_KEY`, `*_TOKEN`, `*_SECRET`,
  `*_PASSWORD`, `*_PRIVATE_KEY`, `*_ACCESS_KEY`

Secrets are replaced with `[REDACTED:<label>:<sha256-prefix>]`. The receipt only
contains counts and hashes, never raw secrets or raw stdout/stderr.

```python
from agent_sandbox import SandboxExecutor, SandboxPolicy

result = SandboxExecutor().run(
    "token = 'sk-proj-replace-me-1234567890'\nprint(token)\n",
    SandboxPolicy(allow_degraded=True),
)
# stdout contains [REDACTED:openai:...], not the key
```

## Fail-closed degradation

V1 defaults to refusal. On Windows/macOS, or when Linux `unshare(2)` fails:

```text
SandboxDegradedError: kernel-level isolation is unavailable on this platform
and allow_degraded is not set; refusing to execute
```

Authorise logical-only execution explicitly:

```python
SandboxPolicy(allow_degraded=True)
```

or, for a single CLI execution:

```bash
agent-sandbox run script.py --allow-degraded
```

An operator can also set `AGENT_SANDBOX_ALLOW_DEGRADED=1`. This is an explicit
authorisation, not a silent fallback. The default remains deny.

The result carries `degraded=True`, and the attestation exposes it so a verifier
can reject logical-only runs if it requires a stronger boundary.

## Attestation receipt

```python
from agent_sandbox import SandboxPolicy, generate_attestation

receipt = generate_attestation(
    "agent_task.py",
    SandboxPolicy(allow_degraded=True),
)
```

The JSON receipt contains:

- `schema: "agent-sandbox.attestation/v5"`
- `code.sha256`, `code.size`, `code.lines`
- `policy.sha256` and a non-secret policy summary
- `static.passed`, AST violations, bytecode violations
- `execution.success`, `exitCode`, `backend`, `degraded`
- `execution.auditEvents` (observation log)
- `execution.credentialsMasked`
- SHA256 of stdout/stderr (raw output is deliberately not embedded)
- `hostSyscallDenylist: ["openat", "openat2"]`
- `predicate` object for `agent-deal`'s `SandboxAttestationPredicate`:
  `type`, `verdict`, `codeSha256`, `policyHash`, `staticChecksPassed`,
  `degraded`, `violations`, `auditEventCount`

The receipt is **unsigned evidence**, not a cryptographic proof of isolation.
A verifier must decide whether logical-only execution is acceptable for its
threat model.

## CLI

```text
agent-sandbox run    <script.py> [--allow-degraded] [--allow-read VPATH] ...
agent-sandbox attest <script.py> [--allow-degraded] [--allow-read VPATH] ...
agent-sandbox check  <script.py> [--allow-import MODULE] [--json]
```

`run` returns the program's exit code (`124` on timeout). `attest` always emits
JSON and exits `0` only when the verdict is `allow`.

Examples on a non-Linux host:

```bash
python -m agent_sandbox run examples/safe_script.py --allow-degraded
python -m agent_sandbox run examples/dangerous_read.py --allow-degraded
python -m agent_sandbox attest examples/safe_script.py --allow-degraded
python -m agent_sandbox check examples/dangerous_eval.py --json
```

## Policy

```python
from agent_sandbox import SandboxPolicy

policy = SandboxPolicy(
    allowed_read_paths=["/workspace"],
    allowed_write_paths=["/workspace"],
    allowed_os_open_paths=["/workspace"],  # empty => all os.open denied
    allowed_imports=[],  # no imports by default
    allow_network=False,  # metadata/logical policy
    allow_degraded=False,  # fail closed by default
    memory_limit_mb=128,
    cpu_time_seconds=3,
    max_file_descriptors=64,
    timeout_seconds=5.0,
    max_output_bytes=262_144,
    initial_files={"/workspace/input.txt": "seed"},
)
```

`allow_network` is recorded in the policy/attestation; it is not a kernel
network namespace guarantee. Use `allowed_imports` only for explicitly trusted
modules; never use it to grant untrusted code arbitrary stdlib access.

## Verification

Cross-platform test suite (Linux/Windows). The logical-only mode exercised by
the runnable tests is explicitly authorized by the test conftest; the production
default remains deny.

```text
Windows (local, this commit): 368 passed
coverage: 97.09% branch coverage (fail-under 95)
ruff: All checks passed
ruff format: 41 files already formatted
mypy: Success: no issues found in 21 source files
```

Linux runs the same suite in the CI matrix (`ubuntu-latest`); the Actions tab
has the latest counts (the Linux environment skips 3 tests that need host
features unavailable there).

## Licensing and CI

- MIT — see [LICENSE](LICENSE)
- CI matrix: Ubuntu + Windows, Python 3.11, `pytest`, `ruff`, `mypy`
- No runtime third-party dependencies

## Honest summary

V1 is a **policy enforcement layer with evidence output**. It is useful for
constraining well-behaved Python agents, catching dangerous source before it
runs, preventing accidental host-file/credential exposure, and producing a
machine-readable attestation. It is **not** a security boundary against
malicious native code. If that is the requirement, use a VM or gVisor.