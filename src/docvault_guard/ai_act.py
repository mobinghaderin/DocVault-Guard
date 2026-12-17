"""EU AI Act screening for an LLM system, with evidence links into this repo.

Takes a system card (YAML: role, intended purpose, use cases) and produces the risk tier,
the obligations that follow, the dates they apply from, and which artefact in DocVault
Guard is evidence for each. Dates reflect the Digital Omnibus on AI, in force since
27 July 2026, which moved the Annex III high-risk deadline to 2 December 2027 and the
Annex I deadline to 2 August 2028. Transparency (Article 50) was not delayed.

This is an engineering checklist that tells a team what to prepare and when. It is not
legal advice, and a real classification needs counsel.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

# Annex III areas (point number -> short name).
ANNEX_III = {
    "biometrics": "1. Biometrics (remote identification, categorisation, emotion recognition)",
    "critical_infrastructure": "2. Critical infrastructure safety components",
    "education": "3. Education and vocational training (admission, assessment, proctoring)",
    "employment": "4. Employment and worker management (recruitment, promotion, termination, "
    "task allocation, monitoring)",
    "essential_services": "5. Access to essential services (credit scoring, public benefits, "
    "insurance pricing, emergency triage)",
    "law_enforcement": "6. Law enforcement",
    "migration": "7. Migration, asylum and border control",
    "justice": "8. Administration of justice and democratic processes",
}

PROHIBITED = {
    "social_scoring": "Social scoring (Art. 5(1)(c))",
    "manipulation": "Subliminal or manipulative techniques causing significant harm (Art. 5(1)(a))",
    "exploit_vulnerabilities": "Exploiting vulnerabilities of age, disability or social situation "
    "(Art. 5(1)(b))",
    "workplace_emotion_recognition": "Emotion recognition in the workplace or education "
    "(Art. 5(1)(f))",
    "untargeted_face_scraping": "Untargeted scraping of facial images (Art. 5(1)(e))",
    "intimate_imagery": "Generating non-consensual intimate imagery or CSAM (added by the "
    "Digital Omnibus)",
}

DATES = {
    "prohibitions": "2 February 2025",
    "ai_literacy": "2 February 2025",
    "gpai": "2 August 2025",
    "transparency": "2 August 2026",
    "transparency_marking_legacy": "2 December 2026",
    "annex_iii": "2 December 2027",
    "annex_i": "2 August 2028",
}


@dataclass(slots=True)
class Obligation:
    article: str
    title: str
    applies_from: str
    evidence: str


@dataclass(slots=True)
class Screening:
    system: str
    tier: str
    reasons: list[str] = field(default_factory=list)
    obligations: list[Obligation] = field(default_factory=list)

    def to_markdown(self) -> str:
        lines = [
            f"## EU AI Act screening: {self.system}",
            "",
            f"**Risk tier: {self.tier}**",
            "",
            *[f"- {r}" for r in self.reasons],
            "",
            "| Article | Obligation | Applies from | Evidence in this repo |",
            "|---|---|---|---|",
        ]
        lines += [
            f"| {o.article} | {o.title} | {o.applies_from} | {o.evidence} |"
            for o in self.obligations
        ]
        lines += [
            "",
            "_Engineering checklist, not legal advice. Dates per the AI Act as amended by the "
            "Digital Omnibus on AI (in force 27 July 2026)._",
        ]
        return "\n".join(lines)


HIGH_RISK_EVIDENCE = [
    ("Art. 9", "Risk management system across the lifecycle",
     "Red-team report with ASR per OWASP category, re-run in CI on every change"),
    ("Art. 10", "Data and data governance",
     "PII redaction and pseudonymisation (`pii.py`), PII benchmark"),
    ("Art. 11", "Technical documentation (Annex IV)",
     "`docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`, this screening"),
    ("Art. 12", "Record-keeping: automatic logs",
     "Approval audit log (`agency/approval.py`), redacted traces (`tracing.py`)"),
    ("Art. 13", "Transparency and instructions for use to deployers",
     "README limitations section, residual-risk list in the red-team report"),
    ("Art. 14", "Human oversight",
     "Approval gates bound to exact arguments (`agency/approval.py`)"),
    ("Art. 15", "Accuracy, robustness and cybersecurity",
     "Prompt-injection defences, tool firewall, sandbox; ASR gate in CI"),
    ("Art. 17", "Quality management system", "Not covered by this repo (organisational)"),
    ("Art. 26", "Deployer duties: use as instructed, monitor, keep logs, inform workers",
     "Logs above; worker information is organisational"),
    ("Art. 27", "Fundamental rights impact assessment (public bodies, some private deployers)",
     "Not covered by this repo (organisational)"),
]  # fmt: skip


def screen(card: dict[str, Any]) -> Screening:
    name = card.get("name", "AI system")
    uses = set(card.get("use_cases", []) or [])
    practices = set(card.get("practices", []) or [])
    s = Screening(name, "minimal risk")

    banned = sorted(practices & PROHIBITED.keys())
    if banned:
        s.tier = "prohibited"
        s.reasons += [PROHIBITED[p] for p in banned]
        s.obligations.append(
            Obligation("Art. 5", "Prohibited practice: may not be placed on the market or used",
                       DATES["prohibitions"], "n/a")
        )  # fmt: skip
        return s

    areas = sorted(uses & ANNEX_III.keys())
    narrow = bool(card.get("narrow_procedural_task", False)) and not card.get("profiling", False)
    if areas and not narrow:
        s.tier = "high risk (Annex III)"
        s.reasons += [f"Annex III area {ANNEX_III[a]}" for a in areas]
        if card.get("profiling"):
            s.reasons.append("Profiles natural persons, so the Art. 6(3) exemption cannot apply")
        s.obligations += [
            Obligation(art, title, DATES["annex_iii"], ev) for art, title, ev in HIGH_RISK_EVIDENCE
        ]
    elif areas:
        s.reasons.append(
            "Annex III area, but documented as a narrow procedural task without profiling "
            "(Art. 6(3)): not high risk, the assessment must be documented and registered"
        )
        s.obligations.append(
            Obligation("Art. 6(4)", "Document the non-high-risk assessment", DATES["annex_iii"],
                       "This screening")
        )  # fmt: skip

    if card.get("interacts_with_people") or card.get("generates_synthetic_content"):
        if s.tier == "minimal risk":
            s.tier = "limited risk (transparency obligations)"
        if card.get("interacts_with_people"):
            s.reasons.append("Interacts directly with people (Art. 50(1))")
            s.obligations.append(
                Obligation("Art. 50(1)", "Tell people they are interacting with an AI system",
                           DATES["transparency"], "UI banner and API response field (deployment)")
            )  # fmt: skip
        if card.get("generates_synthetic_content"):
            s.reasons.append("Generates synthetic text (Art. 50(2))")
            s.obligations.append(
                Obligation(
                    "Art. 50(2)",
                    "Mark generated content as AI-generated in a machine-readable way, unless it "
                    "only assists standard editing or does not substantially alter the input",
                    f"{DATES['transparency']} (systems already on the market: "
                    f"{DATES['transparency_marking_legacy']})",
                    "Answer metadata (deployment)",
                )
            )
    s.obligations.append(
        Obligation("Art. 4", "AI literacy of staff who operate the system", DATES["ai_literacy"],
                   "Study material and runbooks (organisational)")
    )  # fmt: skip
    if card.get("gpai_provider"):
        s.obligations.append(
            Obligation("Arts. 53-55", "GPAI model provider obligations", DATES["gpai"], "n/a")
        )
    else:
        s.reasons.append(
            "Builds on third-party general-purpose models: GPAI duties sit with the model "
            "providers; this system is a downstream AI system"
        )
    if s.tier.startswith("limited") or s.tier == "minimal risk":
        s.obligations.append(
            Obligation("Art. 95", "Voluntary codes of conduct (optional)", "-",
                       "Red-team report and OWASP coverage as voluntary evidence")
        )  # fmt: skip
    return s


def load_card(path: str | Path) -> dict[str, Any]:
    return yaml.safe_load(Path(path).read_text())
