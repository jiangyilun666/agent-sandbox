# agent-sandbox

**Zero-trust, dependency-free Python execution sandbox for AI agent tools.**

`agent-sandbox` is a pure-Python logical sandbox. It is designed for the common
agent-tool case where a model produces a short script and the host wants to stop
the obvious blast radius before running it: reading `/etc/passwd`, writing
outside a workspace, calling `eval`, climbing to `__subclasses__`, contacting the
network, or spawning a shell.

It has **zero runtime dependencies**. Everything is built on the standard
library: `ast`, `builtins`, `os`, `pathlib`, `io`, `socket`, and `subprocess`.

```text
AST check -> restricted builtins -> VFS -> module patches -> sys.path lockdown
```

## What it protects against

| Attack | Layer |
| --- | --- |
| `eval`, `exec`, `compile`, `__import__` | AST interceptor + restricted builtins |
| `.__subclasses__`, `.__globals__`, `.__code__`, `.__class__` | AST interceptor + guarded `getattr` |
| `open("/etc/passwd")`, `../` traversal, symlink escape | virtual file system |
| `pathlib.Path.open`, `io.open`, `io.FileIO`, `io.open_code`, `os.open` | virtual file system patches |
| `os.remove`, `rename`, `mkdir`, `chmod`, `utime`, `listdir`, `scandir` | virtual file system patches |
| `from os import sys`, `from dataclasses import inspect`, `import *` | static import checks + import hook |
| `os.environ`, `os.getenv` | environment deny-list |
| Local `json.py` / `math.py` shadowing an allow-listed module | stdlib-only `sys.path` during execution |
| `os.system`, `subprocess.run`, fork/exec/spawn, `os.kill` | runtime shell policy |
| `os.chdir`, `chroot`, `register_at_fork` | always-blocked process-state guard |
| `socket.socket`, `_socket`, DNS and connection helpers | runtime network policy |
| `import sys`, `import ctypes`, `import importlib` | static denylist + import allow-list |


## Honest threat model

This is a **Python-language logical sandbox**, not a kernel, container, or
virtual machine. The design intentionally avoids Docker, WebAssembly, C
extensions, or a rewritten interpreter. It is a strong speed bump against
untrusted, model-generated Python and a useful defence-in-depth layer, but it is
not a substitute for OS-level isolation when the attacker can run arbitrary
native code or already controls the interpreter's memory.

Important operational notes:

* Module patches are process-global. Sandbox executions are serialised, but a
  host thread that calls `io.open`/`os.open` *during* a sandbox run can observe
  the patched functions. Do not share a process with untrusted concurrent host
  code.
* Path checks are TOCTOU-sensitive. The VFS resolves symlinks before checking,
  but a hostile process with write access to the filesystem could swap a path
  between check and use.
* A custom `opener=` argument to `open()` is rejected. File-descriptor based
  `open()` is rejected.
* The sandbox has no CPU, wall-clock, or memory limits. Run it in a disposable
  worker process if availability matters.
* Sandboxed code can mutate module objects it can reach (for example by
  assigning a new attribute on `os`). Prefer one sandbox per disposable process.
* Local imports and site-packages are removed from `sys.path` while code runs;
  only interpreter-owned stdlib locations remain. Use the built-in allow-list.
* `allow_shell=True` is a deliberate capability grant. Child processes can read
  and write outside the VFS and can perform network I/O even when
  `allow_network=False`; treat shell access as a full-trust switch.
* Filesystem policy is path-based, not inode-based. Pre-existing hard links,
  bind mounts, or a filesystem that changes between check and use can alias a
  path around the policy. Do not grant write access to directories controlled
  by an attacker.
* Do not run the host process as root/Administrator.

## Install

From this directory:

```bash
python -m pip install -e .
```

Or run directly from the source tree without installing:

```bash
PYTHONPATH=src python -m agent_sandbox --help
```

On Windows PowerShell:

```powershell
$env:PYTHONPATH = "src"
python -m agent_sandbox --help
```

## CLI

```text
agent-sandbox run <script.py> [--allow-read DIR] [--allow-write DIR]
                              [--allow-net] [--allow-shell] [--json]
agent-sandbox check <script.py> [--json]
```

Exit codes:

* `run`: `0` only when execution finishes without a policy violation; `1` on a
  static violation, runtime violation, or ordinary Python exception. Explicit
  `SystemExit(n)` values are propagated.
* `check`: `0` when the AST is clean, `1` when dangerous constructs are found.

Examples:

```bash
# Safe: read and write only inside examples/
agent-sandbox run examples/safe_script.py \
  --allow-read examples --allow-write examples

# Blocked read: every read path is empty by default
agent-sandbox run examples/dangerous_read.py

# Blocked before execution by the AST interceptor
agent-sandbox run examples/dangerous_eval.py

# Static-only inspection
agent-sandbox check examples/dangerous_eval.py --json
```

`--allow-read` and `--allow-write` are repeatable. A policy with no read paths
cannot read anything; a policy with no write paths cannot write anything.

### JSON output

`check --json` prints:

```json
{
  "script": "examples/dangerous_eval.py",
  "safe": false,
  "violations": [
    {
      "line": 4,
      "column": 7,
      "code": "dangerous-builtin",
      "message": "use of forbidden builtin 'eval'"
    }
  ],
  "exit_code": 1
}
```

`run --json` prints the `ExecutionResult` fields plus the script path:

```json
{
  "success": false,
  "stdout": "",
  "stderr": "SandboxViolationError: ...",
  "policy_violations": ["Sandbox denied read access to ..."],
  "exit_code": 1,
  "script": "examples/dangerous_read.py"
}
```

File-read failures still honor `--json`; `check` reports them as a synthetic
`io-error` violation and `run` reports them in `stderr` with `success: false`.

## Python API

```python
from agent_sandbox import SandboxExecutor, SandboxPolicy

policy = SandboxPolicy(
    allowed_read_paths=["/srv/agent/workspace"],
    allowed_write_paths=["/srv/agent/workspace/out"],
    allow_network=False,
    allow_shell=False,
)

result = SandboxExecutor().run(
    'print("hello")\nopen("/etc/passwd").read()\n',
    policy,
)

print(result.success)  # False
print(result.exit_code)  # 1
print(result.stdout)  # hello\n
print(result.policy_violations)  # ["Sandbox denied read access to ..."]
```

`ExecutionResult` fields:

```python
@dataclass
class ExecutionResult:
    success: bool
    stdout: str
    stderr: str
    policy_violations: list[str]
    exit_code: int
```

Static-only checks:

```python
from agent_sandbox import check_code

violations = check_code('eval("1 + 1")')
for violation in violations:
    print(violation.line, violation.column, violation.message)
```

## Architecture

### `interceptor.py`

Parses source with `ast.parse`; the target program is never imported or
executed. It rejects:

* names and calls of `eval`, `exec`, `compile`, `__import__`;
* dangerous attributes such as `__subclasses__`, `__globals__`, `__code__`,
  `__bases__`, `__class__`, `__dict__`, frame attributes, generator/coroutine
  internals, and module-internal attributes such as `sys`, `builtins`,
  `modules`, `inspect`, `linecache`, `operator` and `_socket`;
* literal dangerous attribute names passed to `getattr`, `setattr`, or
  `delattr`;
* imports of hard-denied modules (`sys`, `ctypes`, `importlib`, `pickle`,
  `inspect`, `operator`, `threading`, `zoneinfo`, ...);
* `from os import sys`, `from dataclasses import inspect`, star imports and
  relative imports.

Syntax errors and invalid UTF-8 are returned as static violations rather than
raised, which keeps the JSON CLI contract stable.

### `vfs.py`

`VirtualFileSystem` is a callable replacement for `open`. Before delegating it:

1. converts `str`, `bytes`, and `os.PathLike` values to a path;
2. resolves relative paths against the sandbox base directory;
3. canonicalises with `Path.resolve(strict=False)`;
4. checks the result is equal to or below a policy root.

Modes are interpreted as capabilities: `r` requires read, `w`/`a`/`x` require
write, and `+` requires both. A custom opener is denied. A file descriptor is
denied. `os.open`, `io.FileIO`, `io.open_code` and `pathlib.Path.open` are
wrapped too.

The VFS also guards destructive filesystem operations (`remove`, `unlink`,
`rmdir`, `rename`, `replace`, `mkdir`, `makedirs`, `chmod`, `truncate`,
`utime`, `symlink`, `link`) and directory reads (`listdir`, `scandir`). `dir_fd`
arguments are rejected because they make relative-path verification ambiguous.

### `runtime.py`

Builds a restricted `__builtins__` mapping, an import allow-list, and a guarded
`getattr`. The allow-list is deliberately curated: modules with public or
documented `eval`/`exec` helper paths (for example `typing` and `dataclasses`)
are excluded rather than trying to deny every private helper they expose.
Before execution it temporarily:

* replaces `io.open`, `io.FileIO`, `io.open_code`, `os.open`,
  `pathlib.Path.open` and the filesystem-mutation entry points;
* locks `sys.path` to interpreter-owned stdlib locations so a local
  `json.py`/`math.py` cannot be imported and executed with real builtins;
* blocks process-state functions and, unless allowed, the shell and network
  entry points.

Everything is restored in a `finally` block under a process-wide re-entrant
lock. The executor captures `stdout`/`stderr`, reports every violation, and
turns uncaught sandbox violations or ordinary exceptions into `success=False`
with exit code `1`.

## Development

```bash
python -m pip install -e ".[dev]"
python -m pytest
python -m ruff check .
python -m ruff format --check .
```

The suite includes explicit escape attempts: `/etc/passwd` reads, `eval`,
`__subclasses__`, unauthorized writes/deletes, shell/network denial, import
bypasses (`from os import sys`, star imports, local module shadowing),
`pathlib`/`io`/`io.FileIO`/`io.open_code`/`os.open` bypasses, transitive module
internals, plus positive cases for `print()` and authorized file I/O.

Current coverage is above 95% with branch coverage enabled by default.

## License

MIT. This MVP is security-sensitive software: review it before relying on it.
