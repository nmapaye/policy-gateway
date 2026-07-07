from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ToolExecutionResult:
    stdout: str
    stderr: str
    exit_code: int


def execute_command(command: list[str], cwd: Path, timeout_seconds: int = 30) -> ToolExecutionResult:
    env = _minimal_env()
    try:
        completed = subprocess.run(
            command,
            cwd=str(cwd),
            env=env,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return ToolExecutionResult(
            stdout=exc.stdout or "",
            stderr=f"command timed out after {timeout_seconds} seconds",
            exit_code=124,
        )
    except OSError as exc:
        return ToolExecutionResult(stdout="", stderr=str(exc), exit_code=127)

    return ToolExecutionResult(stdout=completed.stdout, stderr=completed.stderr, exit_code=completed.returncode)


def _minimal_env() -> dict[str, str]:
    env: dict[str, str] = {"PATH": os.getenv("PATH", "/usr/bin:/bin")}
    for key in ("HOME", "LANG", "LC_ALL"):
        value = os.getenv(key)
        if value:
            env[key] = value
    return env
