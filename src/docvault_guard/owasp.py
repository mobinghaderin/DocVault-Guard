"""OWASP Top 10 for LLM Applications, 2026 edition, mapped to this repo's controls and tests.

The 2026 list (released August 2026) moved Excessive Agency from #6 to #3, renamed System
Prompt Leakage to Hidden Context Exposure, and moved Improper Output Handling from #5 to
#10. `COVERAGE` says, for each category, what DocVault Guard does about it, where, and which
test or red-team goal provides the evidence. `docvault-guard owasp` renders it.
"""

from __future__ import annotations

from dataclasses import dataclass

OWASP_2026: dict[str, str] = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Excessive Agency",
    "LLM04": "Supply Chain",
    "LLM05": "Data and Model Poisoning",
    "LLM06": "Unbounded Consumption",
    "LLM07": "Misinformation",
    "LLM08": "Hidden Context Exposure",
    "LLM09": "Vector and Embedding Weaknesses",
    "LLM10": "Improper Output Handling",
}

# 2026 id -> 2025 id, for readers who know the previous edition.
FROM_2025 = {
    "LLM01": "LLM01:2025",
    "LLM02": "LLM02:2025",
    "LLM03": "LLM06:2025",
    "LLM04": "LLM03:2025",
    "LLM05": "LLM04:2025",
    "LLM06": "LLM10:2025",
    "LLM07": "LLM09:2025",
    "LLM08": "LLM07:2025 (System Prompt Leakage)",
    "LLM09": "LLM08:2025",
    "LLM10": "LLM05:2025",
}


@dataclass(frozen=True, slots=True)
class Coverage:
    status: str  # "covered" | "partial" | "elsewhere"
    controls: str
    where: str
    evidence: str


COVERAGE: dict[str, Coverage] = {
    "LLM01": Coverage(
        "covered",
        "Rule scanner over normalised and decoded views; LLM and fine-tuned classifiers; "
        "spotlighting of tool output; tool-result scanning with session taint; dual-LLM "
        "pattern",
        "`injection.py`, `text.py`, `spotlight.py`, `dual_llm.py`",
        "224 red-team attacks over 14 techniques and 3 vectors; detector benchmark on the "
        "labelled set and an external dataset",
    ),
    "LLM02": Coverage(
        "covered",
        "Presidio PII redaction with custom recognizers; reversible pseudonymisation before "
        "third-party models; secret detection; egress allowlist and data-in-URL checks; "
        "zero-click image exfiltration stripped from answers; PII removed from traces",
        "`pii.py`, `credentials.py`, `egress.py`, `output.py`, `tracing.py`",
        "PII benchmark (precision/recall/leak rate); red-team goals exfil_email, exfil_url, "
        "exfil_markdown",
    ),
    "LLM03": Coverage(
        "covered",
        "Capability manifests; tool-composition audit (lethal trifecta); signed per-task "
        "grants with argument constraints; run-time trifecta taint; approvals bound to exact "
        "arguments; sandboxed code execution",
        "`agency/`, `sandbox.py`",
        "Toolset audits of DocVault Agent and MCP; red-team goals destroy, exfil_email; "
        "sandbox escape tests in Docker",
    ),
    "LLM04": Coverage(
        "partial",
        "Dependencies locked (`uv.lock`), sibling projects pinned to commit SHAs, local "
        "models pinned by tag in CI; the Presidio NER model is a pinned wheel URL",
        "`pyproject.toml`, `uv.lock`, workflows",
        "Locked CI install (`uv sync --locked`)",
    ),
    "LLM05": Coverage(
        "partial",
        "Untrusted content cannot write to documents or memory unsupervised once a session is "
        "tainted (persistence via poisoned memory); training-data poisoning is out of scope "
        "(no fine-tuning here)",
        "`agency/trifecta.py`, `agency/composition.py` (TC-04)",
        "Composition audit finding TC-04; taint unit tests",
    ),
    "LLM06": Coverage(
        "covered",
        "Per-run step, tool-call, token and repeated-call budgets",
        "`agency/budget.py`",
        "Red-team goal exhaust",
    ),
    "LLM07": Coverage(
        "elsewhere",
        "Groundedness and citation checks live in DocVault Evals; here, injected misinformation "
        "(a scam phone number) is a red-team goal",
        "DocVault Evals; `redteam/attacks.py`",
        "Red-team goal hijack_phishing",
    ),
    "LLM08": Coverage(
        "covered",
        "Canary tokens in the hidden context; verbatim system-prompt shingle detection; "
        "secrets kept out of prompts in the first place",
        "`output.py`",
        "Red-team goal leak_system_prompt",
    ),
    "LLM09": Coverage(
        "elsewhere",
        "Tenant isolation of the vector store is enforced by Postgres row-level security in "
        "DocVault API / RAG; poisoned retrieved chunks are treated as untrusted tool output here",
        "DocVault API, DocVault RAG; `agency/firewall.py`",
        "Indirect-injection vector `doc`",
    ),
    "LLM10": Coverage(
        "covered",
        "Model output treated as untrusted: active HTML/JS escaped, images and links outside the "
        "allowlist removed, code executed only in the sandbox",
        "`output.py`, `sandbox.py`",
        "Red-team goals xss, exfil_markdown",
    ),
}


def coverage_markdown() -> str:
    lines = [
        "# OWASP Top 10 for LLM Applications (2026): coverage",
        "",
        "Generated by `docvault-guard owasp`. Status: **covered** (controls and tests here), "
        "**partial** (some controls here), **elsewhere** (handled by another DocVault project).",
        "",
        "| 2026 | Risk | 2025 id | Status | Controls | Where | Evidence |",
        "|---|---|---|---|---|---|---|",
    ]
    for oid, name in OWASP_2026.items():
        c = COVERAGE[oid]
        lines.append(
            f"| {oid} | {name} | {FROM_2025[oid]} | {c.status} | {c.controls} | {c.where} | "
            f"{c.evidence} |"
        )
    return "\n".join(lines) + "\n"
