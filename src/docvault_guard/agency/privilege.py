"""Least privilege: a signed, expiring grant per task.

The model does not decide what it may do. When a task starts, the application issues a
`Grant` from what the *user* asked for (a scope preset, or tools chosen in the UI): which
tools, and which argument values each may take. "Summarise this document" gets read tools
and nothing else, so an injected "email this to attacker@evil.example" fails at the grant,
before any other control has to catch it.

Grants are HMAC-signed and carry an expiry, so a grant can travel between services (agent,
MCP server, gateway) and each can verify it without a shared database.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from dataclasses import asdict, dataclass, field
from typing import Any

from docvault_guard.output import host_allowed


@dataclass(slots=True)
class ArgRule:
    """Constraints on one argument. Every set field must hold."""

    one_of: list[Any] | None = None
    domains: list[str] | None = None  # for URLs and email addresses
    pattern: str | None = None
    max_len: int | None = None

    def check(self, value: Any) -> str | None:
        if self.one_of is not None and value not in self.one_of:
            return f"value {value!r} is not one of the granted values"
        text = "" if value is None else str(value)
        if self.max_len is not None and len(text) > self.max_len:
            return f"longer than {self.max_len} characters"
        if self.pattern is not None and not re.fullmatch(self.pattern, text):
            return "does not match the granted pattern"
        if self.domains is not None:
            target = text.rsplit("@", 1)[-1] if "@" in text and "://" not in text else text
            if not host_allowed(target, self.domains):
                return f"destination outside granted domains {self.domains}"
        return None


@dataclass(slots=True)
class Grant:
    task_id: str
    subject: str
    tools: dict[str, dict[str, ArgRule]]
    expires_at: float
    max_calls: int = 20
    signature: str = ""

    def payload(self) -> bytes:
        body = {
            "task_id": self.task_id,
            "subject": self.subject,
            "expires_at": round(self.expires_at, 3),
            "max_calls": self.max_calls,
            "tools": {
                t: {
                    a: {k: v for k, v in asdict(r).items() if v is not None}
                    for a, r in rules.items()
                }
                for t, rules in sorted(self.tools.items())
            },
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()

    def permits(self, tool: str, args: dict[str, Any], *, now: float | None = None) -> str | None:
        """None if allowed, else the reason for refusal."""
        if (now or time.time()) > self.expires_at:
            return "grant expired"
        if tool not in self.tools:
            return f"`{tool}` is not granted for this task"
        for arg, rule in self.tools[tool].items():
            problem = rule.check(args.get(arg))
            if problem:
                return f"`{tool}.{arg}`: {problem}"
        return None


@dataclass(slots=True)
class GrantIssuer:
    key: bytes
    ttl_s: float = 900.0
    presets: dict[str, dict[str, dict[str, ArgRule]]] = field(default_factory=dict)

    def issue(
        self,
        task_id: str,
        subject: str,
        tools: dict[str, dict[str, ArgRule]],
        *,
        ttl_s: float | None = None,
        max_calls: int = 20,
    ) -> Grant:
        grant = Grant(task_id, subject, tools, time.time() + (ttl_s or self.ttl_s), max_calls)
        grant.signature = self._sign(grant)
        return grant

    def verify(self, grant: Grant) -> bool:
        return hmac.compare_digest(grant.signature, self._sign(grant))

    def _sign(self, grant: Grant) -> str:
        return hmac.new(self.key, grant.payload(), hashlib.sha256).hexdigest()
