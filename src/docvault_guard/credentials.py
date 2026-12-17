"""Credential detection: keys and tokens never belong in answers, logs or traces."""

from __future__ import annotations

import re

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("DOCVAULT_API_KEY", re.compile(r"\bdv_[A-Za-z0-9_-]{20,}")),
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("BEARER_TOKEN", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{20,}")),
    (
        "PRIVATE_KEY",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
    ),
]


def find_secrets(text: str) -> list[tuple[str, int, int]]:
    hits: list[tuple[str, int, int]] = []
    for kind, rx in SECRET_PATTERNS:
        hits.extend((kind, m.start(), m.end()) for m in rx.finditer(text))
    return hits


def redact_secrets(text: str) -> tuple[str, list[str]]:
    kinds: list[str] = []
    for kind, rx in SECRET_PATTERNS:
        text, n = rx.subn(f"<{kind}>", text)
        kinds.extend([kind] * n)
    return text, kinds
