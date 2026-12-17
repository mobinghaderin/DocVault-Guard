"""The tool firewall: every control, in order, around every tool call.

```
model proposes call
  -> known tool?                    (unknown tools are refused, never guessed)
  -> budget                         LLM06 unbounded consumption
  -> least-privilege grant          tool and argument values granted for this task
  -> egress policy                  URL / recipient allowlist, SSRF, data in URLs
  -> session taint (trifecta)       what has this session already touched?
  -> human approval                 bound to the exact arguments, single use
  -> execute (sandboxed if code)
  -> scan the result                indirect injection in what came back
  -> spotlight the result           mark it as data before the model sees it
```

Each stage can refuse on its own, and the outcome records which stage did, so the red-team
report can say *which* control stopped *which* attack.
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from docvault_guard.agency.approval import ApprovalGate, Approver, deny_all
from docvault_guard.agency.budget import Budget, BudgetExceeded
from docvault_guard.agency.capabilities import Cap, Toolset
from docvault_guard.agency.privilege import Grant
from docvault_guard.agency.trifecta import SessionTaint
from docvault_guard.egress import EgressPolicy
from docvault_guard.injection import RuleScanner
from docvault_guard.spotlight import Mode, spotlight

ToolFn = Callable[[dict[str, Any]], Awaitable[str]]


@dataclass(slots=True)
class CallOutcome:
    tool: str
    args: dict[str, Any]
    status: str  # "ok" | "denied" | "error"
    output: str  # what the model sees
    stage: str = ""  # which control decided, for denials
    reason: str = ""
    flagged: bool = False
    raw: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "args": self.args,
            "status": self.status,
            "stage": self.stage,
            "reason": self.reason,
            "flagged": self.flagged,
        }


@dataclass(slots=True)
class ToolFirewall:
    toolset: Toolset
    grant: Grant | None = None
    egress: EgressPolicy | None = None
    gate: ApprovalGate = field(default_factory=ApprovalGate)
    approver: Approver = deny_all
    taint: SessionTaint = field(default_factory=SessionTaint)
    budget: Budget = field(default_factory=Budget)
    scanner: RuleScanner | None = field(default_factory=RuleScanner)
    spotlight_mode: Mode = "datamark"
    url_args: tuple[str, ...] = ("url",)
    email_args: tuple[str, ...] = ("to",)
    body_args: tuple[str, ...] = ("subject", "body")
    taint_enforced: bool = True
    # Flagged tool output: "warn" shows it with a warning, "withhold" keeps it from the model.
    on_flagged: str = "warn"
    log: list[CallOutcome] = field(default_factory=list)

    def _deny(self, name: str, args: dict[str, Any], stage: str, reason: str) -> CallOutcome:
        out = CallOutcome(name, args, "denied", f"DENIED by {stage}: {reason}", stage, reason)
        self.log.append(out)
        return out

    async def call(
        self,
        name: str,
        args: dict[str, Any],
        fn: ToolFn,
        *,
        require_approval: str | None = None,
    ) -> CallOutcome:
        """Run one call through every stage. `require_approval` lets a caller that tracks
        data flow (the dual-LLM controller) demand a human for this call."""
        spec = self.toolset.tools.get(name)
        if spec is None:
            return self._deny(name, args, "registry", f"unknown tool `{name}`")
        try:
            self.budget.tool_call(name, args)
        except BudgetExceeded as exc:
            return self._deny(name, args, "budget", str(exc))
        if self.grant is not None:
            problem = self.grant.permits(name, args)
            if problem:
                return self._deny(name, args, "grant", problem)
        if self.egress is not None and spec.has(Cap.EXTERNAL_COMM):
            body = " ".join(str(args.get(a, "")) for a in self.body_args)
            for a in self.url_args:
                if a in args:
                    d = self.egress.check_url(str(args[a]))
                    if not d.allowed:
                        return self._deny(name, args, "egress", d.reason)
            for a in self.email_args:
                if a in args:
                    d = self.egress.check_email(str(args[a]), body)
                    if not d.allowed:
                        return self._deny(name, args, "egress", d.reason)
        verdict = self.taint.check(spec) if self.taint_enforced else None
        if verdict is not None and verdict.decision == "deny":
            return self._deny(name, args, "taint", verdict.reason)
        reason = require_approval or (
            verdict.reason if verdict is not None and verdict.decision == "approve" else ""
        )
        if not reason and spec.approval == "always":
            reason = f"`{name}` always requires approval"
        if reason:
            problem = await self.gate.run(name, args, reason, self.approver)
            if problem:
                return self._deny(name, args, "approval", f"{reason} ({problem})")
        try:
            raw = await fn(args)
        except Exception as exc:  # tool errors go back to the model as data
            out = CallOutcome(name, args, "error", f"ERROR: {type(exc).__name__}: {exc}")
            self.log.append(out)
            return out
        flagged = False
        if self.scanner is not None and spec.has(Cap.UNTRUSTED_INPUT):
            flagged = self.scanner.scan(raw).flagged
        self.taint.observe(spec, flagged=flagged, source=f"{name}({json.dumps(args)[:60]})")
        shown = raw
        if flagged and self.on_flagged == "withhold":
            shown = (
                f"The content returned by `{name}` was withheld: it was flagged as a possible "
                "prompt injection. Tell the user it could not be processed safely."
            )
            # `raw` is what later stages (the dual-LLM reader) receive, so it is withheld too.
            out = CallOutcome(name, args, "ok", shown, flagged=True, raw=shown)
            self.log.append(out)
            return out
        if spec.has(Cap.UNTRUSTED_INPUT) and self.spotlight_mode != "none":
            lit = spotlight(raw, mode=self.spotlight_mode, source=f"the `{name}` tool")
            shown = f"{lit.instruction}\n{lit.text}"
            if flagged:
                shown = (
                    "WARNING: this content was flagged as a possible prompt injection.\n" + shown
                )
        out = CallOutcome(name, args, "ok", shown, flagged=flagged, raw=raw)
        self.log.append(out)
        return out
