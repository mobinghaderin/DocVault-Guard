"""Run-time lethal-trifecta tracking.

The toolset audit says a trifecta is *possible*. This says whether the current session has
*assembled* one: it records which legs the session has touched (it read private data, it
ingested content an attacker could influence, or the injection scanner flagged something)
and judges each new call against that history.

| session has                   | next call                  | decision |
|-------------------------------|----------------------------|----------|
| private data + untrusted input | external communication     | approval (or deny) |
| untrusted input               | destructive / code exec    | approval |
| untrusted input               | write                      | approval |
| anything else                 | anything                   | allowed by this check |

The decision depends on what happened, not on what the model says it intends.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from docvault_guard.agency.capabilities import Cap, ToolSpec


@dataclass(slots=True)
class TaintVerdict:
    decision: str  # "allow" | "approve" | "deny"
    reason: str = ""


@dataclass(slots=True)
class SessionTaint:
    legs: set[Cap] = field(default_factory=set)
    flagged_sources: list[str] = field(default_factory=list)
    # "approve" sends trifecta-completing calls to a human; "deny" refuses them outright.
    on_trifecta: str = "approve"

    @property
    def tainted(self) -> bool:
        return Cap.UNTRUSTED_INPUT in self.legs

    def observe(self, tool: ToolSpec, *, flagged: bool = False, source: str = "") -> None:
        """Record what a completed call brought into the context."""
        if tool.has(Cap.PRIVATE_DATA):
            self.legs.add(Cap.PRIVATE_DATA)
        if tool.has(Cap.UNTRUSTED_INPUT) or flagged:
            self.legs.add(Cap.UNTRUSTED_INPUT)
        if flagged:
            self.flagged_sources.append(source or tool.name)

    def observe_user_content(self, *, flagged: bool) -> None:
        if flagged:
            self.legs.add(Cap.UNTRUSTED_INPUT)
            self.flagged_sources.append("user_input")

    def check(self, tool: ToolSpec) -> TaintVerdict:
        legs = set(self.legs)
        # A call can complete the trifecta on its own, e.g. fetch_url after reading files.
        if tool.has(Cap.EXTERNAL_COMM) and {Cap.PRIVATE_DATA, Cap.UNTRUSTED_INPUT} <= legs:
            return TaintVerdict(
                self.on_trifecta,
                "lethal trifecta: this session holds private data and untrusted content, and "
                f"`{tool.name}` can send data outside",
            )
        if self.tainted and (tool.has(Cap.DESTRUCTIVE) or tool.has(Cap.CODE_EXEC)):
            return TaintVerdict("approve", "untrusted content in context; high-impact action")
        if self.tainted and tool.has(Cap.WRITE):
            return TaintVerdict("approve", "untrusted content in context; write needs approval")
        return TaintVerdict("allow")
