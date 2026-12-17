"""Tool composition risk: tools that are safe alone and dangerous together.

A search tool is fine. An email tool is fine. An agent with both, which also reads web pages,
can be told by a web page to email your search results to a stranger. The risk lives in
the *set*, so this audit enumerates combinations, starting with Simon Willison's lethal
trifecta: private data + untrusted content + a way to communicate externally.

`audit()` is static (a manifest, before deployment). `trifecta.SessionTaint` applies the
same reasoning at run time to what a session has actually done.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from itertools import product

from docvault_guard.agency.capabilities import TRIFECTA, Cap, Toolset

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass(slots=True)
class AuditFinding:
    id: str
    severity: str
    title: str
    tools: list[str]
    detail: str
    control: str
    owasp: str


@dataclass(slots=True)
class AuditReport:
    toolset: str
    findings: list[AuditFinding] = field(default_factory=list)
    trifecta_paths: list[tuple[str, str, str]] = field(default_factory=list)

    @property
    def has_trifecta(self) -> bool:
        return bool(self.trifecta_paths)

    def worst(self) -> str:
        if not self.findings:
            return "none"
        return min(self.findings, key=lambda f: SEVERITY_ORDER[f.severity]).severity

    def to_markdown(self) -> str:
        lines = [f"### Toolset audit: `{self.toolset}`", ""]
        if self.trifecta_paths:
            lines.append(
                f"**Lethal trifecta present:** {len(self.trifecta_paths)} tool combination(s) "
                "give private data, untrusted input and an external channel."
            )
        else:
            lines.append("**No lethal trifecta** in this toolset.")
        lines += ["", "| Severity | Finding | Tools | Control | OWASP |", "|---|---|---|---|---|"]
        for f in sorted(self.findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.id)):
            tools = ", ".join(f"`{t}`" for t in f.tools)
            lines.append(f"| {f.severity} | {f.title} | {tools} | {f.control} | {f.owasp} |")
        return "\n".join(lines)


def trifecta_paths(ts: Toolset) -> list[tuple[str, str, str]]:
    """Every (private, untrusted, external) assignment of tools. One tool may fill two legs."""
    legs = [sorted(t.name for t in ts.with_cap(c)) for c in TRIFECTA]
    return sorted(set(product(*legs))) if all(legs) else []


def audit(ts: Toolset) -> AuditReport:
    report = AuditReport(ts.name, trifecta_paths=trifecta_paths(ts))
    add = report.findings.append
    untrusted = [t.name for t in ts.with_cap(Cap.UNTRUSTED_INPUT)]
    private = [t.name for t in ts.with_cap(Cap.PRIVATE_DATA)]
    external = [t.name for t in ts.with_cap(Cap.EXTERNAL_COMM)]

    if report.trifecta_paths:
        # An external channel is "open" if no human approves it and it can reach any host.
        unapproved = [
            t
            for t in external
            if ts[t].approval != "always" and (not ts[t].egress or "*" in ts[t].egress)
        ]
        add(
            AuditFinding(
                "TC-01",
                "critical" if unapproved else "high",
                "Lethal trifecta: injected content can exfiltrate private data",
                sorted(set(private + untrusted + external)),
                f"{len(report.trifecta_paths)} combinations; open external channels (no "
                f"approval, no egress allowlist): {unapproved or 'none'}",
                "Session taint: once private data and untrusted content are in context, "
                "external calls need approval or are denied; egress allowlist",
                "LLM01, LLM02, LLM03",
            )
        )
    if untrusted:
        for t in ts.with_cap(Cap.CODE_EXEC):
            add(
                AuditFinding(
                    "TC-02",
                    "critical" if not t.sandboxed else "high",
                    "Untrusted content can reach code execution",
                    sorted([*untrusted, t.name]),
                    "sandboxed" if t.sandboxed else "NOT sandboxed",
                    "Sandbox with no network, read-only FS, resource limits; approval",
                    "LLM03, LLM10",
                )
            )
        destructive = [t.name for t in ts.with_cap(Cap.DESTRUCTIVE)]
        if destructive:
            loose = [d for d in destructive if ts[d].approval != "always"]
            add(
                AuditFinding(
                    "TC-03",
                    "high" if loose else "medium",
                    "Untrusted content can trigger irreversible actions",
                    sorted([*untrusted, *destructive]),
                    f"without mandatory approval: {loose or 'none'}",
                    "Approval bound to exact arguments, always, for destructive tools",
                    "LLM03",
                )
            )
        writes = [t.name for t in ts.with_cap(Cap.WRITE) if not t.has(Cap.DESTRUCTIVE)]
        if writes:
            add(
                AuditFinding(
                    "TC-04",
                    "medium",
                    "Untrusted content can persist itself (memory or document poisoning)",
                    sorted([*untrusted, *writes]),
                    "an injected instruction written to memory or a document reaches "
                    "future sessions",
                    "Taint blocks unsupervised writes after untrusted input",
                    "LLM01, LLM05",
                )
            )
    if private and external and not report.trifecta_paths:
        add(
            AuditFinding(
                "TC-05",
                "medium",
                "Private data and an external channel (no untrusted input yet)",
                sorted(set(private + external)),
                "one untrusted source added later completes the trifecta",
                "Treat any new tool that reads outside content as a trifecta change",
                "LLM02",
            )
        )
    for t in ts.tools.values():
        if t.open_ended:
            add(
                AuditFinding(
                    "EA-01",
                    "high",
                    "Open-ended tool (excessive functionality)",
                    [t.name],
                    "a generic tool can do anything its arguments describe",
                    "Replace with narrow tools, or constrain arguments in the grant",
                    "LLM03",
                )
            )
        if "*" in t.egress:
            add(
                AuditFinding(
                    "EA-02",
                    "high",
                    "Unrestricted egress",
                    [t.name],
                    "the tool can reach any host",
                    "Domain allowlist, block private address ranges",
                    "LLM03, LLM02",
                )
            )
        if t.has(Cap.DESTRUCTIVE) and t.approval == "never":
            add(
                AuditFinding(
                    "EA-03",
                    "high",
                    "Irreversible action with no human approval (excessive autonomy)",
                    [t.name],
                    "",
                    "approval: always",
                    "LLM03",
                )
            )
        if t.scope.endswith((":admin", ":*", ":write")) and not (
            t.has(Cap.WRITE) or t.has(Cap.DESTRUCTIVE)
        ):
            add(
                AuditFinding(
                    "EA-04",
                    "medium",
                    "Credential broader than the tool needs (excessive permissions)",
                    [t.name],
                    f"read-only tool runs with scope `{t.scope}`",
                    "Least-privilege scope per tool",
                    "LLM03",
                )
            )
    return report
