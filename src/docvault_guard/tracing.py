"""PII in traces: redact span attributes, events and logs before they leave the process.

LLM observability records prompts and completions (OpenInference `input.value`,
OpenTelemetry GenAI `gen_ai.prompt` and friends), which means traces are a copy of every
document and question users ever sent. Trace backends usually have broader access and
longer retention than the application database, so PII has to be removed *before export*.

`RedactingSpanExporter` wraps any exporter (OTLP, console, in-memory) and rewrites each
finished span with string attributes and event attributes redacted. Wrapping the exporter,
rather than a span processor, works because finished spans are immutable: the exporter is
the last point where a copy can be made. `RedactingLogFilter` does the same for logging.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Sequence

from opentelemetry.sdk.trace import Event, ReadableSpan
from opentelemetry.sdk.trace.export import SpanExporter, SpanExportResult

from docvault_guard.credentials import redact_secrets

Redact = Callable[[str], str]

# Attributes that never carry free text: ids, counts, model names. Not worth the NER cost.
_SKIP_SUFFIXES = (".id", "_id", ".count", ".tokens", ".model", ".name", ".system", ".kind")


def make_redact(redactor=None) -> Redact:
    """Secrets always; PII too when a `PIIRedactor` is given."""

    def redact(value: str) -> str:
        value, _ = redact_secrets(value)
        if redactor is not None:
            value = redactor.redact(value).text
        return value

    return redact


def _clean_attrs(attrs, redact: Redact) -> dict:
    out = {}
    for key, value in (attrs or {}).items():
        if isinstance(value, str) and not key.endswith(_SKIP_SUFFIXES):
            out[key] = redact(value)
        elif isinstance(value, (list, tuple)) and value and isinstance(value[0], str):
            out[key] = tuple(redact(v) for v in value)
        else:
            out[key] = value
    return out


def redact_span(span: ReadableSpan, redact: Redact) -> ReadableSpan:
    events = [
        Event(e.name, _clean_attrs(e.attributes, redact), timestamp=e.timestamp)
        for e in span.events
    ]
    return ReadableSpan(
        name=span.name,
        context=span.context,
        parent=span.parent,
        resource=span.resource,
        attributes=_clean_attrs(span.attributes, redact),
        events=events,
        links=span.links,
        kind=span.kind,
        status=span.status,
        start_time=span.start_time,
        end_time=span.end_time,
        instrumentation_scope=span.instrumentation_scope,
    )


class RedactingSpanExporter(SpanExporter):
    def __init__(self, inner: SpanExporter, redact: Redact) -> None:
        self.inner = inner
        self.redact = redact

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        return self.inner.export([redact_span(s, self.redact) for s in spans])

    def shutdown(self) -> None:
        self.inner.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return self.inner.force_flush(timeout_millis)


class RedactingLogFilter(logging.Filter):
    """Redacts the formatted message of every record passing through a handler."""

    def __init__(self, redact: Redact) -> None:
        super().__init__()
        self.redact = redact

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = self.redact(record.getMessage())
        record.args = None
        return True
