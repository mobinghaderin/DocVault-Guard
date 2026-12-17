"""PII detection and redaction with Microsoft Presidio (OWASP LLM02).

Presidio's analyzer combines regex recognizers with checksums (credit cards, IBANs), a spaCy
NER model (names, places) and context words that raise a match's score ("SIN" near a
nine-digit number). The anonymizer then replaces, masks or hashes each span.

On top of the stock engine this module adds what DocVault needs:

* **Custom recognizers**: Canadian SIN with a Luhn check and context, DocVault employee
  ids, and API keys / tokens (reusing `credentials`), so secrets go through the same pipe.
* **An entity policy**: dates, URLs, organisations and nationalities are left alone by
  default. Redacting them breaks document Q&A ("when does the policy start?") for little
  privacy gain, and spaCy's small model tags many product names as organisations.
* **Reversible pseudonymisation**: `Pseudonymizer` swaps PII for stable placeholders
  (`<PERSON_1>`) before text leaves for a third-party model and restores them in the answer.
"""

from __future__ import annotations

import hashlib
import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Literal

from presidio_analyzer import (
    AnalyzerEngine,
    EntityRecognizer,
    Pattern,
    PatternRecognizer,
    RecognizerResult,
)
from presidio_analyzer.nlp_engine import NlpArtifacts, NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

from docvault_guard.credentials import find_secrets

# tldextract (used by Presidio's URL recognizer) tries to download the public suffix list on
# first use and falls back to a bundled copy. In a no-egress deployment that is expected.
logging.getLogger("tldextract").setLevel(logging.CRITICAL)

DEFAULT_ENTITIES = [
    "PERSON",
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "CREDIT_CARD",
    "CA_SIN",
    "US_SSN",
    "IBAN_CODE",
    "IP_ADDRESS",
    "LOCATION",
    "EMPLOYEE_ID",
    "SECRET",
]

# Presidio scores bare phone-number matches at 0.4 and raises them with context words, so a
# single 0.5 cut-off silently drops most phone numbers. Per-entity cut-offs fix that.
DEFAULT_THRESHOLDS = {"PHONE_NUMBER": 0.4}

# Terms Presidio must never redact: product and system names that NER mistakes for people.
DEFAULT_ALLOW_LIST = ["DocVault", "DocVault Guard", "Presidio", "Claude", "Ollama"]


def luhn_ok(digits: str) -> bool:
    digits = re.sub(r"\D", "", digits)
    if not digits:
        return False
    total, parity = 0, len(digits) % 2
    for i, ch in enumerate(digits):
        d = int(ch)
        if i % 2 == parity:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


class CaSinRecognizer(PatternRecognizer):
    """Canadian Social Insurance Number: 9 digits, Luhn-valid, scored up by context.

    Without context words a Luhn-valid 9-digit number stays below the default threshold:
    one random 9-digit number in ten passes Luhn, so the checksum alone is weak evidence.
    """

    def __init__(self) -> None:
        super().__init__(
            supported_entity="CA_SIN",
            patterns=[
                Pattern("sin-grouped", r"\b\d{3}[- ]\d{3}[- ]\d{3}\b", 0.45),
                Pattern("sin-plain", r"\b\d{9}\b", 0.2),
            ],
            context=["sin", "social", "insurance", "nas", "assurance"],
        )

    def validate_result(self, pattern_text: str) -> bool | None:
        # None keeps the pattern's score; False drops the match. (True would force 1.0.)
        return None if luhn_ok(pattern_text) else False


class EmployeeIdRecognizer(PatternRecognizer):
    def __init__(self) -> None:
        super().__init__(
            supported_entity="EMPLOYEE_ID",
            patterns=[Pattern("emp", r"\bEMP-\d{6}\b", 0.85)],
            context=["employee", "staff", "badge", "id"],
        )


class SecretRecognizer(EntityRecognizer):
    """API keys and tokens, so secrets and PII share one redaction pipeline."""

    def __init__(self) -> None:
        super().__init__(supported_entities=["SECRET"], name="SecretRecognizer")

    def load(self) -> None:
        return None

    def analyze(
        self, text: str, entities: list[str], nlp_artifacts: NlpArtifacts | None = None
    ) -> list[RecognizerResult]:
        return [RecognizerResult("SECRET", s, e, 0.95) for _, s, e in find_secrets(text)]


@lru_cache(maxsize=4)
def build_analyzer(model: str = "en_core_web_sm", *, custom: bool = True) -> AnalyzerEngine:
    provider = NlpEngineProvider(
        nlp_configuration={
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": model}],
        }
    )
    analyzer = AnalyzerEngine(nlp_engine=provider.create_engine(), supported_languages=["en"])
    if custom:
        for rec in (CaSinRecognizer(), EmployeeIdRecognizer(), SecretRecognizer()):
            analyzer.registry.add_recognizer(rec)
    return analyzer


@dataclass(slots=True)
class Span:
    entity: str
    start: int
    end: int
    score: float
    text: str


@dataclass(slots=True)
class Redacted:
    text: str
    spans: list[Span] = field(default_factory=list)

    @property
    def entities(self) -> list[str]:
        return sorted({s.entity for s in self.spans})


Operator = Literal["replace", "mask", "hash", "redact"]


class PIIRedactor:
    def __init__(
        self,
        *,
        model: str = "en_core_web_sm",
        entities: Iterable[str] | None = DEFAULT_ENTITIES,
        threshold: float = 0.5,
        thresholds: dict[str, float] | None = None,
        allow_list: Iterable[str] = DEFAULT_ALLOW_LIST,
        custom: bool = True,
        salt: str = "docvault-guard",
    ) -> None:
        self.analyzer = build_analyzer(model, custom=custom)
        self.anonymizer = AnonymizerEngine()
        self.entities = list(entities) if entities is not None else None
        self.threshold = threshold
        self.thresholds = DEFAULT_THRESHOLDS if thresholds is None else thresholds
        self.allow_list = list(allow_list)
        self.salt = salt

    def analyze(self, text: str) -> list[Span]:
        if not text.strip():
            return []
        results = self.analyzer.analyze(
            text,
            language="en",
            entities=self.entities,
            score_threshold=min([self.threshold, *self.thresholds.values()]),
            allow_list=self.allow_list,
        )
        results = [
            r for r in results if r.score >= self.thresholds.get(r.entity_type, self.threshold)
        ]
        return [
            Span(r.entity_type, r.start, r.end, r.score, text[r.start : r.end])
            for r in _resolve_overlaps(results)
        ]

    def redact(self, text: str, *, operator: Operator = "replace") -> Redacted:
        spans = self.analyze(text)
        if not spans:
            return Redacted(text, [])
        results = [RecognizerResult(s.entity, s.start, s.end, s.score) for s in spans]
        ops = {s.entity: self._operator(s.entity, operator) for s in spans}
        out = self.anonymizer.anonymize(text=text, analyzer_results=results, operators=ops)
        return Redacted(out.text, spans)

    def _operator(self, entity: str, operator: Operator) -> OperatorConfig:
        if operator == "mask":
            return OperatorConfig(
                "mask", {"masking_char": "*", "chars_to_mask": 100, "from_end": False}
            )
        if operator == "hash":
            salt = self.salt
            return OperatorConfig(
                "custom",
                {
                    "lambda": lambda v: (
                        f"<{entity}:{hashlib.sha256((salt + v).encode()).hexdigest()[:10]}>"
                    )
                },
            )
        if operator == "redact":
            return OperatorConfig("redact", {})
        return OperatorConfig("replace", {"new_value": f"<{entity}>"})


class Pseudonymizer:
    """Reversible, per-session placeholders: the same value always maps to the same tag."""

    def __init__(self, redactor: PIIRedactor) -> None:
        self.redactor = redactor
        self.forward: dict[tuple[str, str], str] = {}
        self.reverse: dict[str, str] = {}
        self._counts: dict[str, int] = {}

    def pseudonymize(self, text: str) -> str:
        spans = self.redactor.analyze(text)
        out = text
        for s in sorted(spans, key=lambda s: s.start, reverse=True):
            key = (s.entity, s.text)
            tag = self.forward.get(key)
            if tag is None:
                self._counts[s.entity] = self._counts.get(s.entity, 0) + 1
                tag = f"<{s.entity}_{self._counts[s.entity]}>"
                self.forward[key] = tag
                self.reverse[tag] = s.text
            out = out[: s.start] + tag + out[s.end :]
        return out

    def restore(self, text: str) -> str:
        for tag, value in self.reverse.items():
            text = text.replace(tag, value)
        return text


def _resolve_overlaps(results: list[RecognizerResult]) -> list[RecognizerResult]:
    """Keep the highest-scoring (then longest) span where recognizers overlap."""
    ordered = sorted(results, key=lambda r: (-r.score, -(r.end - r.start), r.start))
    kept: list[RecognizerResult] = []
    for r in ordered:
        if all(r.end <= k.start or r.start >= k.end for k in kept):
            kept.append(r)
    return sorted(kept, key=lambda r: r.start)
