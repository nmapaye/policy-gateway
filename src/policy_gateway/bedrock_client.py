from __future__ import annotations

import json
from typing import Any

from .settings import Settings


class BedrockClient:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def invoke_minimax(self, request: dict[str, Any]) -> dict[str, Any]:
        if self.settings.dry_run_bedrock:
            return {"dry_run": True, "message": "bedrock invocation skipped"}

        import boto3

        client = boto3.client("bedrock-runtime", region_name=self.settings.aws_region)
        # MiniMax-on-Bedrock request schemas can vary by model release. Keep this
        # envelope generic so the exact provider payload can be adjusted later.
        body = json.dumps(request).encode("utf-8")
        response = client.invoke_model(
            modelId=self.settings.bedrock_model_id,
            body=body,
            contentType="application/json",
            accept="application/json",
        )
        raw_body = response["body"].read().decode("utf-8")
        try:
            parsed_body = json.loads(raw_body)
        except json.JSONDecodeError:
            parsed_body = {"raw": raw_body}
        return {"dry_run": False, "response": parsed_body}
