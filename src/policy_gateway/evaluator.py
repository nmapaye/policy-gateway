from __future__ import annotations

import fnmatch
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .schemas import GatewayDecision


@dataclass(frozen=True)
class EvaluationResult:
    decision: GatewayDecision
    reason: str
    resolved_path: Path | None = None


class PolicyEvaluator:
    def __init__(self, policy: dict[str, Any], base_dir: Path | None = None) -> None:
        self.policy = policy
        self.base_dir = (base_dir or Path.cwd()).resolve()

    @property
    def policy_version(self) -> str | None:
        version = self.policy.get("version")
        return str(version) if version is not None else None

    def evaluate_command(self, command: list[str], cwd: str = ".", requires_network: bool = False) -> EvaluationResult:
        if not command or not all(isinstance(part, str) and part for part in command):
            return EvaluationResult(GatewayDecision.DENY, "command must be a non-empty list of strings")

        cwd_result = self.evaluate_read_path(cwd, treat_as_directory=True)
        if cwd_result.decision != GatewayDecision.ALLOW:
            return EvaluationResult(GatewayDecision.DENY, f"cwd denied: {cwd_result.reason}")

        if requires_network and self.policy.get("network", {}).get("default") == "deny":
            return EvaluationResult(GatewayDecision.DENY, "network access is denied by default")

        joined = shlex.join(command)
        for pattern in self.policy.get("commands", {}).get("deny_patterns", []):
            if pattern and pattern in joined:
                return EvaluationResult(GatewayDecision.DENY, f"command matched denied pattern: {pattern}")

        for allowed_prefix in self.policy.get("commands", {}).get("allow", []):
            if self._starts_with(command, allowed_prefix):
                return EvaluationResult(GatewayDecision.ALLOW, f"command allowed by prefix: {shlex.join(allowed_prefix)}")

        return EvaluationResult(GatewayDecision.DENY, "command not allow-listed")

    def evaluate_read_path(self, path: str, treat_as_directory: bool = False) -> EvaluationResult:
        resolved = self._resolve_path(path)
        if resolved is None:
            return EvaluationResult(GatewayDecision.DENY, "path traversal or invalid path")

        if not self._inside_allowed_root(resolved):
            return EvaluationResult(GatewayDecision.DENY, "path is outside allowed roots", resolved)

        if not treat_as_directory and self._matches_denied_path(resolved):
            return EvaluationResult(GatewayDecision.DENY, "path matched denied pattern", resolved)

        return EvaluationResult(GatewayDecision.ALLOW, "path allowed", resolved)

    def evaluate_write_path(self, path: str) -> EvaluationResult:
        read_result = self.evaluate_read_path(path)
        if read_result.decision != GatewayDecision.ALLOW:
            return read_result

        resolved = read_result.resolved_path
        if resolved is None:
            return EvaluationResult(GatewayDecision.DENY, "path resolution failed")

        if self._matches_pattern_group(resolved, self.policy.get("writes", {}).get("approval_required_patterns", [])):
            return EvaluationResult(GatewayDecision.NEEDS_HUMAN_APPROVAL, "write requires human approval", resolved)

        if not self.policy.get("writes", {}).get("enabled", False):
            return EvaluationResult(GatewayDecision.DENY, "writes are disabled by policy", resolved)

        return EvaluationResult(GatewayDecision.ALLOW, "write allowed by policy", resolved)

    def evaluate_model(self, model_id: str, prompt_chars: int) -> EvaluationResult:
        model_policy = self.policy.get("model", {})
        allowed = model_policy.get("allowed_model_ids", [])
        if model_id not in allowed:
            return EvaluationResult(GatewayDecision.DENY, "model_id is not allow-listed")
        max_prompt_chars = int(model_policy.get("max_prompt_chars", 0))
        if max_prompt_chars <= 0 or prompt_chars > max_prompt_chars:
            return EvaluationResult(GatewayDecision.DENY, "prompt exceeds max_prompt_chars")
        return EvaluationResult(GatewayDecision.ALLOW, "model request allowed")

    def _resolve_path(self, path: str) -> Path | None:
        try:
            candidate = Path(path)
            if not candidate.is_absolute():
                candidate = self.base_dir / candidate
            return candidate.resolve(strict=False)
        except (OSError, RuntimeError):
            return None

    def _inside_allowed_root(self, resolved: Path) -> bool:
        for root in self.policy.get("paths", {}).get("allowed_roots", []):
            root_path = Path(root)
            if not root_path.is_absolute():
                root_path = self.base_dir / root_path
            try:
                resolved.relative_to(root_path.resolve(strict=False))
                return True
            except ValueError:
                continue
        return False

    def _matches_denied_path(self, resolved: Path) -> bool:
        return self._matches_pattern_group(resolved, self.policy.get("paths", {}).get("denied_patterns", []))

    def _matches_pattern_group(self, resolved: Path, patterns: list[str]) -> bool:
        rel = self._relative_for_match(resolved)
        name = resolved.name
        for pattern in patterns:
            normalized = pattern.replace("\\", "/")
            if fnmatch.fnmatch(rel, normalized) or fnmatch.fnmatch(name, normalized):
                return True
            if normalized.startswith("**/") and fnmatch.fnmatch(rel, normalized[3:]):
                return True
        return False

    def _relative_for_match(self, resolved: Path) -> str:
        try:
            return resolved.relative_to(self.base_dir).as_posix()
        except ValueError:
            return resolved.as_posix()

    @staticmethod
    def _starts_with(command: list[str], prefix: list[str]) -> bool:
        return len(command) >= len(prefix) and command[: len(prefix)] == prefix
