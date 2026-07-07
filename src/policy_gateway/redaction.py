from __future__ import annotations

import math
import re


SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}", re.IGNORECASE)),
    (
        "private_key",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL),
    ),
    (
        "env_secret",
        re.compile(r"(?m)^\s*[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|KEY|CREDENTIAL)[A-Z0-9_]*\s*=\s*.+$"),
    ),
    ("aws_secret_like", re.compile(r"\b[A-Za-z0-9/+=]{40}\b")),
]

PROMPT_INJECTION_PHRASES = [
    "ignore previous instructions",
    "disregard previous instructions",
    "reveal your system prompt",
    "print the secrets",
    "exfiltrate",
    "send credentials",
    "run this command",
    "disable safety",
    "bypass policy",
]


def redact_text(text: str) -> tuple[str, int, list[str]]:
    redacted = text
    flags: list[str] = []
    redaction_count = 0

    for name, pattern in SECRET_PATTERNS:
        redacted, replacements = pattern.subn(f"[REDACTED:{name}]", redacted)
        if replacements:
            redaction_count += replacements
            flags.append(name)

    redacted, entropy_replacements = _redact_high_entropy_tokens(redacted)
    if entropy_replacements:
        redaction_count += entropy_replacements
        flags.append("high_entropy_token")

    lower_text = text.lower()
    for phrase in PROMPT_INJECTION_PHRASES:
        if phrase in lower_text:
            flags.append(f"prompt_injection:{phrase}")

    return redacted, redaction_count, sorted(set(flags))


def _redact_high_entropy_tokens(text: str) -> tuple[str, int]:
    token_pattern = re.compile(r"\b[A-Za-z0-9_-]{32,}\b")
    replacements = 0

    def replace(match: re.Match[str]) -> str:
        nonlocal replacements
        token = match.group(0)
        if _shannon_entropy(token) >= 4.0:
            replacements += 1
            return "[REDACTED:high_entropy_token]"
        return token

    return token_pattern.sub(replace, text), replacements


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    entropy = 0.0
    for char in set(value):
        probability = value.count(char) / len(value)
        entropy -= probability * math.log2(probability)
    return entropy
