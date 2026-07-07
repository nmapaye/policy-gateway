from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


class GatewayDecision(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    NEEDS_HUMAN_APPROVAL = "needs_human_approval"
    ERROR = "error"


class ShellCommandRequest(BaseModel):
    session_id: str = Field(default="unknown")
    command: list[str] = Field(min_length=1)
    cwd: str = "."
    requires_network: bool = False
    writes_files: bool = False
    timeout_seconds: int = Field(default=30, ge=1, le=120)


class ReadFileRequest(BaseModel):
    session_id: str = Field(default="unknown")
    path: str


class WriteFileRequest(BaseModel):
    session_id: str = Field(default="unknown")
    path: str
    content: str


class BedrockModelRequest(BaseModel):
    session_id: str = Field(default="unknown")
    model_id: str
    prompt: str | None = None
    messages: list[dict[str, Any]] | None = None
    temperature: float | None = Field(default=None, ge=0, le=2)
    max_tokens: int | None = Field(default=None, ge=1, le=100000)


class OutputScanRequest(BaseModel):
    session_id: str = Field(default="unknown")
    source: Literal["tool", "model", "unknown"] = "unknown"
    output: str


class GatewayResponse(BaseModel):
    decision: GatewayDecision
    reason: str
    stdout: str | None = None
    stderr: str | None = None
    exit_code: int | None = None
    content: str | None = None
    redacted_output: str | None = None
    redaction_count: int = 0
    flags: list[str] = Field(default_factory=list)
    model_response: dict[str, Any] | None = None
    path: str | None = None
