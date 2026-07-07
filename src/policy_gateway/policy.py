from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


class PolicyError(RuntimeError):
    pass


def load_policy(policy_path: str | Path) -> dict[str, Any]:
    path = Path(policy_path)
    if not path.exists():
        raise PolicyError(f"policy file not found: {path}")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise PolicyError(f"invalid policy yaml: {exc}") from exc
    if not isinstance(data, dict):
        raise PolicyError("policy must be a mapping")
    if data.get("default") != "deny":
        raise PolicyError("policy must fail closed with default: deny")
    return data
