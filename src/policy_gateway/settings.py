from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    policy_path: Path
    aws_region: str
    bedrock_model_id: str
    dry_run_bedrock: bool


def get_settings() -> Settings:
    return Settings(
        policy_path=Path(os.getenv("POLICY_GATEWAY_POLICY_PATH", "policy.yaml")),
        aws_region=os.getenv("AWS_REGION", "us-east-1"),
        bedrock_model_id=os.getenv("BEDROCK_MODEL_ID", "minimax-text-01"),
        dry_run_bedrock=os.getenv("DRY_RUN_BEDROCK", "true").lower() == "true",
    )
