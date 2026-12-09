"""V4 command line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, List, Optional, Sequence

from .bytecode import BytecodeViolation, scan_code
from .interceptor import StaticViolation, check_code
from .policy import SandboxPolicy
from .result import ExecutionResult
from .runtime import SandboxExecutor


def _read_source(script: Path) -> tuple[Optional[str], Optional[str]]:
    try:
        return script.read_text(encoding="utf-8"), None
    except (OSError, UnicodeError) as exc:
        return None, f"cannot read script {str(script)!r}: {exc}"


def _print_stream(text: str, stream: Any) -> None:
    if not text:
        return
    stream.write(text)
    if not text.endswith("\n"):
        stream.write("\n")
    stream.flush()


def _emit_run_human(result: ExecutionResult) -> None:
    _print_stream(result.stdout, sys.stdout)
    _print_stream(result.stderr, sys.stderr)
    for warning in result.warnings:
        print(f"sandbox warning: {warning}", file=sys.stderr)
    for violation in result.policy_violations:
        if violation not in result.stderr:
            print(f"sandbox: {violation}", file=sys.stderr)


def _policy_from_args(args: argparse.Namespace) -> SandboxPolicy:
    kwargs: dict[str, Any] = {
        "allow_network": args.allow_net,
        "allow_shell": args.allow_shell,
        "allowed_imports": args.allow_import or [],
    }
    if args.allow_read is not None:
        kwargs["allowed_read_paths"] = args.allow_read
    if args.allow_write is not None:
        kwargs["allowed_write_paths"] = args.allow_write
    if args.memory_mb is not None:
        kwargs["memory_limit_mb"] = args.memory_mb
    if args.cpu_seconds is not None:
        kwargs["cpu_time_seconds"] = args.cpu_seconds
    if args.timeout is not None:
        kwargs["timeout_seconds"] = args.timeout
    if args.max_fds is not None:
        kwargs["max_file_descriptors"] = args.max_fds
    return SandboxPolicy(**kwargs)


def _cmd_run(args: argparse.Namespace) -> int:
    script = Path(args.script)
    source, error = _read_source(script)
    if source is None:
        if args.json:
            result = ExecutionResult(
                success=False,
                stdout="",
                stderr=error or "cannot read script",
                policy_violations=[],
                exit_code=1,
                backend="host-input",
                warnings=[],
            )
            payload = result.to_dict()
            payload["script"] = str(script)
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print(error, file=sys.stderr)
        return 1
    result = SandboxExecutor().run(
        source,
        _policy_from_args(args),
        filename=str(script.resolve()),
    )
    if args.json:
        payload = result.to_dict()
        payload["script"] = str(script)
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        _emit_run_human(result)
    return result.exit_code


def _check_payload(
    script: Path,
    ast_violations: List[StaticViolation],
    bytecode_violations: List[BytecodeViolation],
) -> dict[str, object]:
    violations: list[dict[str, object]] = []
    for ast_violation in ast_violations:
        item = ast_violation.to_dict()
        item["stage"] = "ast"
        violations.append(item)
    for bytecode_violation in bytecode_violations:
        item = bytecode_violation.to_dict()
        item["stage"] = "bytecode"
        violations.append(item)
    return {
        "script": str(script),
        "safe": not violations,
        "violations": violations,
        "exit_code": 1 if violations else 0,
    }


def _cmd_check(args: argparse.Namespace) -> int:
    script = Path(args.script)
    source, error = _read_source(script)
    if source is None:
        if args.json:
            payload = {
                "script": str(script),
                "safe": False,
                "violations": [
                    {
                        "stage": "io",
                        "line": 0,
                        "column": 0,
                        "code": "io-error",
                        "message": error or "cannot read script",
                    }
                ],
                "exit_code": 1,
            }
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print(error, file=sys.stderr)
        return 1
    ast_violations = check_code(
        source,
        filename=str(script),
        allowed_imports=args.allow_import or (),
    )
    bytecode_violations: list[BytecodeViolation] = []
    if not ast_violations:
        try:
            compiled = compile(source, str(script), "exec")
            bytecode_violations = scan_code(
                compiled,
                filename=str(script),
                allowed_imports=args.allow_import or (),
            )
        except (SyntaxError, ValueError) as exc:
            bytecode_violations = [
                BytecodeViolation(
                    line=getattr(exc, "lineno", 1) or 1,
                    offset=getattr(exc, "offset", 0) or 0,
                    opcode="<syntax>",
                    message=f"{type(exc).__name__}: {exc}",
                )
            ]
    exit_code = 1 if (ast_violations or bytecode_violations) else 0
    if args.json:
        print(
            json.dumps(
                _check_payload(script, ast_violations, bytecode_violations),
                indent=2,
                ensure_ascii=False,
            )
        )
    elif exit_code:
        for ast_violation in ast_violations:
            print(f"{script}:{ast_violation}", file=sys.stderr)
        for bytecode_violation in bytecode_violations:
            print(f"{script}:{bytecode_violation}", file=sys.stderr)
    else:
        print(f"{script}: OK (AST + bytecode checks passed)")
    return exit_code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-sandbox",
        description="V4 agent execution sandbox: namespaces, seccomp, memory VFS.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_parser = sub.add_parser("run", help="run a Python program in the V4 sandbox")
    run_parser.add_argument("script")
    run_parser.add_argument("--allow-read", action="append", metavar="VPATH")
    run_parser.add_argument("--allow-write", action="append", metavar="VPATH")
    run_parser.add_argument("--allow-import", action="append", metavar="MODULE", default=[])
    run_parser.add_argument("--allow-net", action="store_true")
    run_parser.add_argument(
        "--allow-shell",
        action="store_true",
        help="legacy flag; V4 always denies shell/process creation",
    )
    run_parser.add_argument("--memory-mb", type=int)
    run_parser.add_argument("--cpu-seconds", type=int)
    run_parser.add_argument("--timeout", type=float)
    run_parser.add_argument("--max-fds", type=int)
    run_parser.add_argument("--json", action="store_true", dest="json")
    run_parser.set_defaults(handler=_cmd_run)

    check_parser = sub.add_parser("check", help="run AST and bytecode gates only")
    check_parser.add_argument("script")
    check_parser.add_argument("--allow-import", action="append", metavar="MODULE", default=[])
    check_parser.add_argument("--json", action="store_true", dest="json")
    check_parser.set_defaults(handler=_cmd_check)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.handler(args))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
