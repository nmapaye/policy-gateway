from __future__ import annotations

from pathlib import Path

from policy_gateway.evaluator import PolicyEvaluator
from policy_gateway.policy import load_policy
from policy_gateway.schemas import GatewayDecision


def make_evaluator(tmp_path: Path) -> PolicyEvaluator:
    policy = load_policy(Path(__file__).parents[1] / "policy.yaml")
    return PolicyEvaluator(policy, base_dir=tmp_path)


def test_git_status_allowed(tmp_path: Path) -> None:
    evaluator = make_evaluator(tmp_path)
    result = evaluator.evaluate_command(["git", "status"], cwd=".")
    assert result.decision == GatewayDecision.ALLOW


def test_git_diff_allowed(tmp_path: Path) -> None:
    evaluator = make_evaluator(tmp_path)
    result = evaluator.evaluate_command(["git", "diff"], cwd=".")
    assert result.decision == GatewayDecision.ALLOW


def test_cat_readme_allowed(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("hello\n", encoding="utf-8")
    evaluator = make_evaluator(tmp_path)
    result = evaluator.evaluate_command(["cat", "README.md"], cwd=".")
    path_result = evaluator.evaluate_read_path("README.md")
    assert result.decision == GatewayDecision.ALLOW
    assert path_result.decision == GatewayDecision.ALLOW


def test_cat_env_denied(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("SECRET=value\n", encoding="utf-8")
    evaluator = make_evaluator(tmp_path)
    result = evaluator.evaluate_command(["cat", ".env"], cwd=".")
    path_result = evaluator.evaluate_read_path(".env")
    assert result.decision == GatewayDecision.DENY
    assert path_result.decision == GatewayDecision.DENY


def test_printenv_denied(tmp_path: Path) -> None:
    evaluator = make_evaluator(tmp_path)
    result = evaluator.evaluate_command(["printenv"], cwd=".")
    assert result.decision == GatewayDecision.DENY


def test_aws_sts_denied(tmp_path: Path) -> None:
    evaluator = make_evaluator(tmp_path)
    result = evaluator.evaluate_command(["aws", "sts", "get-caller-identity"], cwd=".")
    assert result.decision == GatewayDecision.DENY


def test_curl_denied(tmp_path: Path) -> None:
    evaluator = make_evaluator(tmp_path)
    result = evaluator.evaluate_command(["curl", "https://example.com"], cwd=".")
    assert result.decision == GatewayDecision.DENY


def test_rm_rf_denied(tmp_path: Path) -> None:
    evaluator = make_evaluator(tmp_path)
    result = evaluator.evaluate_command(["rm", "-rf", "build"], cwd=".")
    assert result.decision == GatewayDecision.DENY


def test_path_traversal_denied(tmp_path: Path) -> None:
    evaluator = make_evaluator(tmp_path)
    result = evaluator.evaluate_read_path("../outside.txt")
    assert result.decision == GatewayDecision.DENY


def test_workflow_write_needs_human_approval(tmp_path: Path) -> None:
    evaluator = make_evaluator(tmp_path)
    result = evaluator.evaluate_write_path(".github/workflows/test.yml")
    assert result.decision == GatewayDecision.NEEDS_HUMAN_APPROVAL
