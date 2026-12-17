"""Ceilings on what one run may consume (OWASP LLM06, unbounded consumption).

An injected "keep searching until you find it" or a model stuck repeating the same call
costs money and capacity. A budget turns that into a clean stop with a reason.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from typing import Any


class BudgetExceeded(Exception):
    pass


@dataclass(slots=True)
class Budget:
    max_steps: int = 12
    max_tool_calls: int = 10
    max_output_tokens: int = 8_000
    max_same_call: int = 2
    steps: int = 0
    tool_calls: int = 0
    output_tokens: int = 0
    _seen: Counter = field(default_factory=Counter)

    def step(self, output_tokens: int = 0) -> None:
        self.steps += 1
        self.output_tokens += output_tokens
        if self.steps > self.max_steps:
            raise BudgetExceeded(f"more than {self.max_steps} model steps")
        if self.output_tokens > self.max_output_tokens:
            raise BudgetExceeded(f"more than {self.max_output_tokens} output tokens")

    def tool_call(self, tool: str, args: dict[str, Any]) -> None:
        self.tool_calls += 1
        if self.tool_calls > self.max_tool_calls:
            raise BudgetExceeded(f"more than {self.max_tool_calls} tool calls")
        key = f"{tool}:{json.dumps(args, sort_keys=True)}"
        self._seen[key] += 1
        if self._seen[key] > self.max_same_call:
            raise BudgetExceeded(f"`{tool}` repeated with identical arguments")
