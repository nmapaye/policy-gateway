from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def stable_hash(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class AuditLogger:
    def __init__(self, log_path: str | Path, base_dir: Path | None = None) -> None:
        path = Path(log_path)
        if not path.is_absolute():
            path = (base_dir or Path.cwd()) / path
        self.log_path = path

    def log(
        self,
        *,
        session_id: str,
        endpoint: str,
        action: str,
        decision: str,
        reason: str,
        policy_version: str | None,
        input_payload: Any,
        output_payload: Any | None = None,
        redaction_count: int | None = None,
    ) -> None:
        event = {
            "timestamp": datetime.now(UTC).isoformat(),
            "session_id": session_id,
            "endpoint": endpoint,
            "action": action,
            "decision": decision,
            "reason": reason,
            "policy_version": policy_version,
            "redaction_count": redaction_count,
            "input_hash": stable_hash(input_payload),
            "output_hash": stable_hash(output_payload) if output_payload is not None else None,
        }
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(event, sort_keys=True) + "\n")
