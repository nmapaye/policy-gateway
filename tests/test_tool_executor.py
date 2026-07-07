from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import patch

from policy_gateway.app import tool_shell
from policy_gateway.schemas import ShellCommandRequest
from policy_gateway.tool_executor import execute_command


def test_allowed_harmless_command_executes(tmp_path: Path) -> None:
    result = execute_command([sys.executable, "-c", "print('ok')"], cwd=tmp_path, timeout_seconds=5)
    assert result.exit_code == 0
    assert result.stdout.strip() == "ok"


def test_denied_command_is_never_executed() -> None:
    with patch("policy_gateway.app.execute_command") as mocked_execute:
        response = tool_shell(
            ShellCommandRequest(
                session_id="test-session",
                command=["printenv"],
                cwd=".",
                requires_network=False,
                writes_files=False,
            )
        )

    assert response.decision == "deny"
    mocked_execute.assert_not_called()
