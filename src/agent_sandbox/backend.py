"""Parent-side process orchestration for the V5 logical sandbox."""

from __future__ import annotations

import multiprocessing
import os
import pickle
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .credentials import CredentialVault
from .limits import (
    backend_label,
    close_windows_job,
    create_windows_job,
    fallback_warning,
    kill_process_group,
    terminate_windows_job,
)
from .policy import SandboxPolicy
from .result import ExecutionResult
from .worker import worker_main

_IS_WINDOWS = os.name == "nt"
_IS_POSIX = os.name == "posix"
_CREATE_NEW_PROCESS_GROUP = 0x00000200


def _spawn_main_safe() -> bool:
    """multiprocessing spawn requires a real ``.py`` main module on Windows."""

    main = sys.modules.get("__main__")
    filename = getattr(main, "__file__", None)
    if not filename:
        return False
    path = Path(filename)
    return path.is_file() and path.suffix.lower() == ".py"


def _terminate_multiprocessing(
    process: Any,
    job: int | None,
    warnings: list[str],
) -> None:
    if job is not None:
        terminate_windows_job(job, warnings)
    if _IS_POSIX and process.pid:
        try:
            kill_process_group(process.pid, sig=getattr(signal, "SIGKILL", 9))
        except (OSError, ProcessLookupError):
            pass
    try:
        if process.is_alive():
            process.kill()
    except (OSError, AttributeError):
        pass


def _terminate_popen(
    process: subprocess.Popen[bytes],
    job: int | None,
    warnings: list[str],
) -> None:
    if job is not None:
        terminate_windows_job(job, warnings)
    if _IS_POSIX:
        try:
            kill_process_group(process.pid, sig=getattr(signal, "SIGKILL", 9))
        except (OSError, ProcessLookupError):
            pass
    if process.poll() is None:
        process.kill()
    try:
        process.wait(timeout=1.0)
    except (subprocess.TimeoutExpired, OSError):
        pass


def _read_available(conn: Any) -> dict[str, Any] | None:
    try:
        if conn.poll(0.05):
            value = conn.recv()
            if isinstance(value, dict):
                return value
    except (EOFError, OSError, ValueError):
        return None
    return None


def _make_result(
    raw: dict[str, Any],
    warnings: list[str],
) -> ExecutionResult:
    child_warnings = raw.get("warnings", [])
    if isinstance(child_warnings, list):
        warnings.extend(str(item) for item in child_warnings)
    return ExecutionResult(
        success=bool(raw.get("success", False)),
        stdout=str(raw.get("stdout", "")),
        stderr=str(raw.get("stderr", "")),
        policy_violations=[str(item) for item in raw.get("policy_violations", [])],
        exit_code=int(raw.get("exit_code", 1)),
        backend=str(raw.get("backend", backend_label())),
        warnings=list(dict.fromkeys(warnings)),
        degraded=bool(raw.get("degraded", False)),
        audit_events=[str(item) for item in raw.get("audit_events", [])],
        credentials_masked=int(raw.get("credentials_masked", 0)),
    )


def _run_multiprocessing(
    source: str,
    policy: SandboxPolicy,
    *,
    filename: str,
) -> ExecutionResult:
    context = multiprocessing.get_context("spawn")
    parent_conn, child_conn = context.Pipe(duplex=False)
    payload: dict[str, Any] = {"code": source, "filename": filename, "policy": policy}
    process = context.Process(target=worker_main, args=(child_conn, payload), daemon=False)
    warnings: list[str] = []
    if not _IS_WINDOWS:
        warning = fallback_warning()
        if warning:
            warnings.append(warning)
    job: int | None = None
    try:
        process.start()
        child_conn.close()
        if _IS_WINDOWS and process.pid is not None:
            job = create_windows_job(process.pid, policy, warnings)
        deadline = time.monotonic() + policy.timeout_seconds
        result: dict[str, Any] | None = None
        while time.monotonic() < deadline:
            result = _read_available(parent_conn)
            if result is not None:
                break
            if not process.is_alive():
                result = _read_available(parent_conn)
                break
            time.sleep(0.01)
        if result is None:
            timed_out = process.is_alive() and time.monotonic() >= deadline
            _terminate_multiprocessing(process, job, warnings)
            job = None
            process.join(1.0)
            result = _read_available(parent_conn)
            if result is None:
                if timed_out:
                    return ExecutionResult(
                        success=False,
                        stdout="",
                        stderr=f"Sandbox timed out after {policy.timeout_seconds:.3f}s",
                        policy_violations=["timeout: wall-clock limit exceeded"],
                        exit_code=124,
                        backend=backend_label(),
                        warnings=warnings,
                    )
                return ExecutionResult(
                    success=False,
                    stdout="",
                    stderr=(
                        "Sandbox worker terminated before returning a result; "
                        "a memory/CPU limit or worker timeout may have fired"
                    ),
                    policy_violations=["resource: worker terminated"],
                    exit_code=1,
                    backend=backend_label(),
                    warnings=warnings,
                )
            process.join(0.5)
        return _make_result(result, warnings)
    finally:
        try:
            parent_conn.close()
        except OSError:
            pass
        if process.is_alive():
            _terminate_multiprocessing(process, job, warnings)
            job = None
        if _IS_WINDOWS and job is not None:
            close_windows_job(job, warnings)


def _run_subprocess(
    source: str,
    policy: SandboxPolicy,
    *,
    filename: str,
) -> ExecutionResult:
    """Fallback used when multiprocessing spawn cannot safely import __main__."""

    payload = pickle.dumps({"code": source, "filename": filename, "policy": policy})
    env = os.environ.copy()
    CredentialVault.from_environment(env).scrub_environment(env)
    src = str(Path(__file__).resolve().parents[1])
    env["PYTHONPATH"] = src + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    command = [sys.executable, "-m", "agent_sandbox._stdio_worker"]
    creationflags = _CREATE_NEW_PROCESS_GROUP if _IS_WINDOWS else 0
    process = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        creationflags=creationflags,
        start_new_session=_IS_POSIX,
    )
    warnings: list[str] = []
    job: int | None = None
    if _IS_WINDOWS:
        job = create_windows_job(process.pid, policy, warnings)
    try:
        try:
            stdout, stderr = process.communicate(payload, timeout=policy.timeout_seconds)
        except subprocess.TimeoutExpired:
            _terminate_popen(process, job, warnings)
            job = None
            return ExecutionResult(
                success=False,
                stdout="",
                stderr=f"Sandbox timed out after {policy.timeout_seconds:.3f}s",
                policy_violations=["timeout: wall-clock limit exceeded"],
                exit_code=124,
                backend=backend_label(),
                warnings=warnings,
            )
        if not stdout:
            detail = stderr.decode("utf-8", "replace").strip()
            return ExecutionResult(
                success=False,
                stdout="",
                stderr=detail or "sandbox worker produced no result",
                policy_violations=["resource: worker terminated"],
                exit_code=1,
                backend=backend_label(),
                warnings=warnings,
            )
        try:
            raw = pickle.loads(stdout)
        except (pickle.PickleError, EOFError, ValueError) as exc:
            return ExecutionResult(
                success=False,
                stdout="",
                stderr=f"invalid worker result: {exc}",
                policy_violations=["backend: invalid worker result"],
                exit_code=1,
                backend=backend_label(),
                warnings=warnings,
            )
        if not isinstance(raw, dict):
            return ExecutionResult(
                success=False,
                stdout="",
                stderr="invalid worker result type",
                policy_violations=["backend: invalid worker result"],
                exit_code=1,
                backend=backend_label(),
                warnings=warnings,
            )
        return _make_result(raw, warnings)
    finally:
        if process.poll() is None:
            _terminate_popen(process, job, warnings)
            job = None
        if _IS_WINDOWS and job is not None:
            close_windows_job(job, warnings)


def run_isolated(
    source: str,
    policy: SandboxPolicy,
    *,
    filename: str = "<sandbox>",
) -> ExecutionResult:
    if not isinstance(policy, SandboxPolicy):
        raise TypeError("policy must be a SandboxPolicy")
    if not _spawn_main_safe():
        return _run_subprocess(source, policy, filename=filename)
    return _run_multiprocessing(source, policy, filename=filename)


__all__ = ["run_isolated"]
