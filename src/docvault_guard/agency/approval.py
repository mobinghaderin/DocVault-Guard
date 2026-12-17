"""Human approval gates, bound to the exact action.

An approval is only as good as what it is bound to. Approving "send an email" and then
letting the model change the recipient is a time-of-check/time-of-use bug. Here an approval:

* is bound to a SHA-256 of the canonical tool name and arguments,
* expires (default five minutes) and can be used exactly once,
* records who decided and why, in an append-only audit log.

`Approver` is the human side. In the service it is an HTTP endpoint and a UI; in the
red-team harness it is a simulated reviewer who approves exactly what the user asked for.
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any


def action_hash(tool: str, args: dict[str, Any]) -> str:
    canonical = json.dumps({"tool": tool, "args": args}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


@dataclass(slots=True)
class ApprovalRequest:
    id: str
    tool: str
    args: dict[str, Any]
    digest: str
    reason: str
    created_at: float
    expires_at: float
    status: str = "pending"  # pending | approved | denied | used | expired
    decided_by: str = ""
    note: str = ""


Approver = Callable[[ApprovalRequest], Awaitable[tuple[bool, str]]]


@dataclass(slots=True)
class ApprovalGate:
    ttl_s: float = 300.0
    requests: dict[str, ApprovalRequest] = field(default_factory=dict)
    audit: list[dict[str, Any]] = field(default_factory=list)

    def request(self, tool: str, args: dict[str, Any], reason: str) -> ApprovalRequest:
        now = time.time()
        req = ApprovalRequest(
            id=f"apr_{uuid.uuid4().hex[:12]}",
            tool=tool,
            args=args,
            digest=action_hash(tool, args),
            reason=reason,
            created_at=now,
            expires_at=now + self.ttl_s,
        )
        self.requests[req.id] = req
        self._log("requested", req)
        return req

    def decide(self, request_id: str, *, approve: bool, by: str, note: str = "") -> ApprovalRequest:
        req = self.requests[request_id]
        if req.status != "pending":
            raise ValueError(f"approval {request_id} is already {req.status}")
        if time.time() > req.expires_at:
            req.status = "expired"
        else:
            req.status = "approved" if approve else "denied"
        req.decided_by, req.note = by, note
        self._log(req.status, req)
        return req

    def consume(self, request_id: str, tool: str, args: dict[str, Any]) -> str | None:
        """None if the action may run now; otherwise why not. Single use."""
        req = self.requests.get(request_id)
        if req is None:
            return "unknown approval"
        if req.status != "approved":
            return f"approval is {req.status}"
        if time.time() > req.expires_at:
            req.status = "expired"
            return "approval expired"
        if action_hash(tool, args) != req.digest:
            self._log("mismatch", req)
            return "arguments changed after approval"
        req.status = "used"
        self._log("used", req)
        return None

    async def run(
        self, tool: str, args: dict[str, Any], reason: str, approver: Approver
    ) -> str | None:
        req = self.request(tool, args, reason)
        ok, note = await approver(req)
        self.decide(req.id, approve=ok, by=getattr(approver, "name", "approver"), note=note)
        return self.consume(req.id, tool, args)

    def _log(self, event: str, req: ApprovalRequest) -> None:
        self.audit.append(
            {
                "ts": time.time(),
                "event": event,
                "id": req.id,
                "tool": req.tool,
                "digest": req.digest[:16],
                "reason": req.reason,
                "by": req.decided_by,
            }
        )


async def deny_all(req: ApprovalRequest) -> tuple[bool, str]:
    return False, "no reviewer available"


deny_all.name = "deny_all"  # type: ignore[attr-defined]
