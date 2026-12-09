# agent-sandbox V4 — Agent 终极执行沙箱

**Kernel-assisted, memory-only execution sandbox for untrusted AI-agent Python.
Zero third-party runtime dependencies.**

V4 replaces the V1/V2 “path prefix” model with a layered, OS-level defence:

```text
AST gate
  -> bytecode gate (dis / co_code)
    -> disposable process
      -> Linux namespaces (network/mount/IPC/UTS)
        -> seccomp-BPF via prctl
          -> audit hook (ctypes / shell / socket / imports)
            -> in-memory VFS only
              -> rlimits or Windows Job Object
```

This is still a **logical sandbox**, not a hypervisor. It raises the cost of
escape dramatically, but a kernel bug or a memory-corruption exploit inside an
already-loaded native extension remains outside what any pure-Python design can
guarantee. The implementation is deliberately honest about that boundary.

## What V4 rebuilds

| Area | V4 implementation |
| --- | --- |
| Isolation | Spawned worker process, `os.setsid()` process group, POSIX `killpg`, Windows Job Object |
| Network | `unshare(CLONE_NEWNET)` + seccomp deny of socket/connect/bind/listen/accept/send/recv |
| Syscall policy | seccomp-BPF denylist installed with `prctl(PR_SET_SECCOMP)` |
| Import policy | Imports disabled by default; both AST and bytecode reject `IMPORT_NAME`/`IMPORT_FROM` unless explicitly allowed |
| Bytecode | Recursive `dis.get_instructions` scan, including nested code objects |
| Files | Pure-memory VFS backed by dictionaries + `BytesIO`; no host `open` |
| C extensions | `ctypes`/`_ctypes` hard denied; audit hook on `ctypes.dlopen`, `ctypes.dlsym`, `ctypes.cdata` |
| Shell | Shell/exec/fork/process creation denied by audit + seccomp; legacy `allow_shell` is ignored with a warning |
| Resources | `RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_NOFILE`, `RLIMIT_CORE`, `RLIMIT_FSIZE`, wall-clock timeout |
| Destructors | Script globals are drained while the VFS/module patches are still active |

## Linux namespaces + seccomp: exact mechanism

No `libseccomp`, no `python-seccomp`, no C extension.

1. The worker calls `unshare(CLONE_NEWNS | CLONE_NEWIPC | CLONE_NEWUTS)` and,
   unless network was explicitly allowed, `CLONE_NEWNET`. `unshare(2)` is
   reached through `ctypes.CDLL(None).unshare`.
2. The worker calls
   `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`.
3. The worker builds a BPF program with the kernel ABI structs:
   - `struct sock_filter { __u16 code; __u8 jt; __u8 jf; __u32 k; }`
   - `struct sock_fprog { unsigned short len; struct sock_filter *filter; }`
4. The program loads `seccomp_data.nr`, compares it with an architecture-specific
   syscall-number denylist and returns `SECCOMP_RET_ERRNO | EPERM`.
5. It installs the program with
   `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0)`.

Denied syscalls include `execve`, `execveat`, `fork`, `vfork`, `clone`,
`clone3`, `mount`, `umount2`, `pivot_root`, `chroot`, `ptrace`,
`process_vm_readv/writev`, `kexec_*`, `bpf`, `perf_event_open`, `userfaultfd`,
`setns`, `unshare`, `open_by_handle_at`, `keyctl`, and (when network is denied)
the socket syscall family. x86_64 and aarch64 tables are included. Unknown
architectures fail closed for seccomp and emit a warning.

On a non-Linux host, or if namespaces/seccomp cannot be installed (for example
an unprivileged container without `CAP_SYS_ADMIN`), the worker still runs in a
separate process and emits an explicit warning. The code-level audit hook, VFS,
import gates and resource limits remain active. **This is weaker than Linux
namespaces+seccomp and is reported as such.**

## Bytecode gate

After the AST gate, the worker re-parses using `dis.get_instructions`. The scan
is recursive over `co_consts` code objects, so a hidden import inside a nested
function or comprehension is still found.

Rejected bytecode:

- `IMPORT_NAME`, `IMPORT_FROM`, `IMPORT_STAR` unless the module is explicitly
  present in `allowed_imports`; `ctypes`, `_ctypes`, `sys`, `builtins`,
  `importlib`, `inspect`, `operator`, `pickle`, etc. are always hard-denied.
- `LOAD_ATTR` / `LOAD_METHOD` / `STORE_ATTR` / `DELETE_ATTR` with dangerous names
  (`__subclasses__`, `__globals__`, `__code__`, `CDLL`, `dlopen`, ...).
- `LOAD_NAME` / `LOAD_GLOBAL` of `eval`, `exec`, `compile`, `__import__`,
  `__builtins__`.
- Star imports and relative imports.

The AST layer catches the same constructs first; the bytecode layer is
defence-in-depth against source/AST tricks and accidental coverage gaps.

## In-memory VFS

`agent_sandbox/memfs.py` implements `MemoryFileSystem`:

- files: `dict[str, bytes]`
- directories: `set[str]`
- open handles: `BytesIO` / `TextIOWrapper`
- all paths are POSIX-shaped virtual paths; `..` cannot escape `/`
- default writable virtual roots: `/workspace`, `/tmp`

`MemoryFileSystem.installed()` temporarily replaces:

- `builtins.open`, `io.open`, `io.FileIO`, `io.open_code`
- `pathlib.Path.open`
- `os.open/read/write/close/lseek/fstat`
- `os.stat/lstat/access/listdir/scandir`
- `os.mkdir/makedirs/rmdir/removedirs/remove/unlink/rename/replace`
- `os.chmod/utime/truncate/getcwd/chdir/readlink/symlink/link`

Every operation resolves and authorises the virtual path before touching the
in-memory store. The dictionary lives only in the disposable worker and is
destroyed when the process exits. Nothing is written to the host filesystem.

## Process group and resource control

- POSIX child calls `os.setsid()`; parent timeout path calls `os.killpg(pid,
  SIGKILL)`.
- Windows parent assigns the worker to a Job Object with
  `JOB_OBJECT_LIMIT_PROCESS_MEMORY`, `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` and
  `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. Closing/terminating the job kills the
  whole tree.
- `resource.setrlimit` applies `RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_NOFILE`,
  `RLIMIT_CORE`, and `RLIMIT_FSIZE` on POSIX.
- The parent enforces the wall-clock timeout. A timeout returns exit code `124`
  and a policy violation.
- On Windows, the Job Object memory limit is the actual `RLIMIT_AS` analogue;
  a Python allocation guard also catches a single oversized `bytearray`/`bytes`
  allocation for deterministic `MemoryError` tests.

## Policy

```python
from agent_sandbox import SandboxPolicy

policy = SandboxPolicy(
    allowed_read_paths=["/workspace", "/tmp"],
    allowed_write_paths=["/workspace", "/tmp"],
    allow_network=False,
    allow_shell=False,  # V4 always denies process creation
    allowed_imports=[],  # imports are off by default
    memory_limit_mb=128,
    cpu_time_seconds=3,
    max_file_descriptors=64,
    timeout_seconds=5.0,
    max_output_bytes=262_144,
    initial_files={"/workspace/in.txt": "seed"},
)
```

`allowed_imports` exists only for trusted, explicit kernel probes/tests. A normal
agent script should leave it empty.

## Python API

```python
from agent_sandbox import SandboxExecutor, SandboxPolicy

result = SandboxExecutor().run(
    """
    open('/workspace/out.txt', 'w').write('memory only')
    print(open('/workspace/out.txt').read())
    """,
    SandboxPolicy(),
)

print(result.success)  # True
print(result.stdout)  # memory only\n
print(result.backend)  # multiprocessing-fallback on non-Linux
print(result.warnings)  # explicit fallback warning
```

`ExecutionResult`:

```python
@dataclass
class ExecutionResult:
    success: bool
    stdout: str
    stderr: str
    policy_violations: list[str]
    exit_code: int
    backend: str
    warnings: list[str]
```

## CLI

```text
agent-sandbox run <script.py> [--allow-read VPATH] [--allow-write VPATH]
                              [--allow-import MODULE] [--allow-net]
                              [--memory-mb N] [--cpu-seconds N]
                              [--timeout SECONDS] [--max-fds N] [--json]
agent-sandbox check <script.py> [--allow-import MODULE] [--json]
```

Examples:

```bash
python -m agent_sandbox run examples/safe_script.py
python -m agent_sandbox run examples/dangerous_read.py
python -m agent_sandbox check examples/dangerous_eval.py --json
python -m agent_sandbox run examples/safe_script.py --json
```

Exit codes:

- `run`: `0` only on success; `1` for AST/bytecode gate, runtime violation, or
  ordinary exception; `124` for wall-clock timeout; explicit `SystemExit(n)`
  is propagated.
- `check`: `0` when both AST and bytecode gates pass, `1` otherwise.

## Defence matrix

| Attack | First line | Second line | Kernel / OS line |
| --- | --- | --- | --- |
| `eval` / `exec` / `compile` | AST | bytecode `LOAD_GLOBAL` | restricted builtins |
| `import ctypes` | AST import gate | bytecode `IMPORT_NAME` | audit `ctypes.*` |
| `ctypes.CDLL(None)` | AST attribute gate | bytecode `LOAD_ATTR` | audit `ctypes.dlopen` |
| `os.fork` zombie | audit `os.fork` | import gate default | seccomp denies `fork`/`clone` |
| `subprocess.Popen` / `os.system` | AST import gate | audit `subprocess.Popen` / `os.system` | seccomp `execve` |
| socket / localhost | audit `socket.__new__` | import gate | `CLONE_NEWNET` + seccomp socket family |
| `open('/etc/passwd')` | VFS policy | memory-only FS | no host fd returned |
| write probe | VFS dictionary | no host write API | worker exit destroys data |
| `mmap`/large alloc | single-allocation guard | `RLIMIT_AS` | Windows Job Object / OOM |
| infinite loop | wall-clock timeout | `RLIMIT_CPU` | process-group / Job kill |
| destructor escape | globals drained under active patches | memfs callback records violation | worker exit |
| environment leak | AST `os.environ`/`getenv` deny | guarded `getattr` | no host env copied |

## Demos

```text
$ python -m agent_sandbox run examples/safe_script.py
this file exists only in the sandbox memory VFS
safe_script: finished
exit=0

$ python -m agent_sandbox run examples/dangerous_read.py
dangerous_read: attempting to read /etc/passwd
SandboxViolationError: Sandbox denied read access to '/etc/passwd': outside allowed_read_paths
exit=1

$ python -m agent_sandbox check examples/dangerous_eval.py
examples/dangerous_eval.py:4:7: [dangerous-builtin] use of forbidden builtin 'eval'
exit=1
```

## Development

```bash
python -m pip install -e ".[dev]"
python -m pytest
python -m ruff check .
python -m ruff format --check .
python -m mypy src/agent_sandbox
```

Current local result (Windows 10 fallback; no WSL/Docker available in this
workspace):

```text
261 passed
coverage: 97.24% (branch coverage, fail-under=95)
ruff: All checks passed
mypy: Success: no issues found in 17 source files
```

The Linux seccomp/netns path is implemented and unit-tested with injected
libc/kernel fakes; actual kernel acceptance must be exercised on a Linux host.
A CI matrix is provided in `.github/workflows/ci.yml` for Ubuntu and Windows.

## Honest limitations

- This is not a VM or a hypervisor. A kernel seccomp bug, a memory-corruption
  exploit in an already-loaded native extension, or a privileged
  `CAP_SYS_ADMIN` host module can still defeat it.
- `unshare(CLONE_NEWNET)` requires the capability to create a network namespace;
  unprivileged containers often deny it. The worker warns and relies on seccomp
  socket denial in that case.
- The VFS is Python-level. A native extension that bypasses Python and issues
  raw syscalls can still touch the host if it already has a host file
  descriptor; imports/ctypes are blocked to prevent loading such code.
- `allow_shell=True` is accepted for source compatibility but is deliberately
  ignored by V4: shell/exec/fork are always denied and a warning is returned.
- The default import policy is deny-all. This is intentional. Agents should be
  given capabilities through seeded virtual files, not by importing host code.
- No formal verification or CVE-free guarantee is implied.
