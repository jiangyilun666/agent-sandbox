"""Command line interface for agent-sandbox."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional, Sequence

from .interceptor import StaticViolation, check_code
from .policy import SandboxPolicy
from .runtime import ExecutionResult, SandboxExecutor


def _read_source(script: Path) -> tuple[Optional[str], Optional[str]]:
    try:
        return script.read_text(encoding="utf-8"), None
    except (OSError, UnicodeError) as exc:
        return None, f"cannot read script {str(script)!r}: {exc}"


def _static_payload(script: Path, violations: List[StaticViolation]) -> dict[str, object]:
    return {
        "script": str(script),
        "safe": not violations,
        "violations": [violation.to_dict() for violation in violations],
        "exit_code": 1 if violations else 0,
    }


def _run_payload(script: Path, result: ExecutionResult) -> dict[str, object]:
    payload = result.to_dict()
    payload["script"] = str(script)
    return payload


def _print_stream(text: str, stream) -> None:
    if not text:
        return
    stream.write(text)
    if not text.endswith("\n"):
        stream.write("\n")
    stream.flush()


def _already_reported(violation: str, stderr: str) -> bool:
    if violation in stderr:
        return True
    if violation.startswith("static:") and violation[len("static:") :] in stderr:
        return True
    return False


def _emit_run_human(result: ExecutionResult) -> None:
    _print_stream(result.stdout, sys.stdout)
    _print_stream(result.stderr, sys.stderr)
    for violation in result.policy_violations:
        if not _already_reported(violation, result.stderr):
            print(f"sandbox: {violation}", file=sys.stderr)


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
            )
            print(json.dumps(_run_payload(script, result), indent=2, ensure_ascii=False))
        else:
            print(error, file=sys.stderr)
        return 1

    policy = SandboxPolicy(
        allowed_read_paths=args.allow_read or [],
        allowed_write_paths=args.allow_write or [],
        allow_network=args.allow_net,
        allow_shell=args.allow_shell,
    )
    result = SandboxExecutor().run(
        source,
        policy,
        filename=str(script.resolve()),
    )

    if args.json:
        print(json.dumps(_run_payload(script, result), indent=2, ensure_ascii=False))
    else:
        _emit_run_human(result)
    return result.exit_code


def _cmd_check(args: argparse.Namespace) -> int:
    script = Path(args.script)
    source, error = _read_source(script)
    if source is None:
        if args.json:
            violation = StaticViolation(
                line=0,
                column=0,
                code="io-error",
                message=error or "cannot read script",
            )
            print(
                json.dumps(
                    _static_payload(script, [violation]),
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            print(error, file=sys.stderr)
        return 1

    violations = check_code(source, filename=str(script))
    exit_code = 1 if violations else 0
    if args.json:
        print(
            json.dumps(
                _static_payload(script, violations),
                indent=2,
                ensure_ascii=False,
            )
        )
    elif violations:
        for violation in violations:
            print(f"{script}:{violation}", file=sys.stderr)
        print(
            f"{script}: {len(violations)} dangerous construct(s) detected",
            file=sys.stderr,
        )
    else:
        print(f"{script}: OK")
    return exit_code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-sandbox",
        description="Zero-trust, dependency-free Python execution sandbox.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser("run", help="run a Python script in the sandbox")
    run_parser.add_argument("script", help="path to the Python script")
    run_parser.add_argument(
        "--allow-read",
        action="append",
        metavar="DIR",
        default=[],
        help="allow reading a directory or file (repeatable)",
    )
    run_parser.add_argument(
        "--allow-write",
        action="append",
        metavar="DIR",
        default=[],
        help="allow writing a directory or file (repeatable)",
    )
    run_parser.add_argument(
        "--allow-net",
        action="store_true",
        help="allow network access",
    )
    run_parser.add_argument(
        "--allow-shell",
        action="store_true",
        help="allow shell and subprocess execution",
    )
    run_parser.add_argument(
        "--json",
        action="store_true",
        dest="json",
        help="emit machine-readable JSON",
    )
    run_parser.set_defaults(handler=_cmd_run)

    check_parser = subparsers.add_parser(
        "check",
        help="statically inspect a script without executing it",
    )
    check_parser.add_argument("script", help="path to the Python script")
    check_parser.add_argument(
        "--json",
        action="store_true",
        dest="json",
        help="emit machine-readable JSON",
    )
    check_parser.set_defaults(handler=_cmd_check)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.handler(args))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
