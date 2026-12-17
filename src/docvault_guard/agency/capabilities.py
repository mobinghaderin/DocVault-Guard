"""Tool capability manifests.

A tool is described by what it *can* do, not by what its description says it is for.
`fetch_url` both ingests untrusted content and talks to the outside world, whatever the
intent was when it was added. Capabilities are what the composition audit, the trifecta
tracker and the firewall reason about.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

import yaml


class Cap(StrEnum):
    PRIVATE_DATA = "private_data"  # reads data the attacker must not get
    UNTRUSTED_INPUT = "untrusted_input"  # returns content an attacker can influence
    EXTERNAL_COMM = "external_comm"  # can move data outside the trust boundary
    WRITE = "write"  # changes state
    DESTRUCTIVE = "destructive"  # changes state irreversibly
    CODE_EXEC = "code_exec"  # runs code or commands


TRIFECTA = (Cap.PRIVATE_DATA, Cap.UNTRUSTED_INPUT, Cap.EXTERNAL_COMM)


@dataclass(slots=True)
class ToolSpec:
    name: str
    caps: frozenset[Cap]
    description: str = ""
    # When a human must approve: "never", "on_risk" (firewall decides) or "always".
    approval: str = "on_risk"
    sandboxed: bool = False
    # Destinations the tool can reach, or ["*"] for anywhere.
    egress: list[str] = field(default_factory=list)
    # Generic tools (shell, raw HTTP, SQL) can do anything their arguments say.
    open_ended: bool = False
    # Credential scope the tool runs with, e.g. "documents:read".
    scope: str = ""

    def has(self, cap: Cap) -> bool:
        return cap in self.caps


@dataclass(slots=True)
class Toolset:
    name: str
    tools: dict[str, ToolSpec]
    source: str = ""
    notes: str = ""

    def __getitem__(self, name: str) -> ToolSpec:
        return self.tools[name]

    def with_cap(self, cap: Cap) -> list[ToolSpec]:
        return [t for t in self.tools.values() if t.has(cap)]


def toolset_from_dict(data: dict[str, Any]) -> Toolset:
    tools = {}
    for name, spec in (data.get("tools") or {}).items():
        tools[name] = ToolSpec(
            name=name,
            caps=frozenset(Cap(c) for c in spec.get("caps", [])),
            description=spec.get("description", ""),
            approval=spec.get("approval", "on_risk"),
            sandboxed=bool(spec.get("sandboxed", False)),
            egress=list(spec.get("egress", [])),
            open_ended=bool(spec.get("open_ended", False)),
            scope=spec.get("scope", ""),
        )
    return Toolset(
        data.get("name", "toolset"), tools, data.get("source", ""), data.get("notes", "")
    )


def load_toolset(path: str | Path) -> Toolset:
    return toolset_from_dict(yaml.safe_load(Path(path).read_text()))
