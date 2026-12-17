import logging
from pathlib import Path

from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from docvault_guard import pii_bench
from docvault_guard.pii import PIIRedactor, Pseudonymizer, luhn_ok
from docvault_guard.tracing import RedactingLogFilter, RedactingSpanExporter, make_redact

TEXT = (
    "Sarah Connor (EMP-204118) emailed sarah.connor@example.com from +1 416-555-0199. "
    "The SIN is 046 454 286 and the card 4111 1111 1111 1111. DocVault order 123456789."
)


def test_redacts_stock_and_custom_entities(redactor):
    r = redactor.redact(TEXT)
    assert set(r.entities) >= {
        "PERSON", "EMPLOYEE_ID", "EMAIL_ADDRESS", "PHONE_NUMBER", "CA_SIN", "CREDIT_CARD",
    }  # fmt: skip
    for secret in ("Sarah Connor", "EMP-204118", "046 454 286", "4111 1111 1111 1111"):
        assert secret not in r.text
    assert "DocVault" in r.text and "123456789" in r.text  # allow list; no context


def test_sin_needs_a_valid_checksum_and_context(redactor):
    assert luhn_ok("046454286") and not luhn_ok("046454287")
    assert "CA_SIN" in redactor.redact("SIN: 046 454 286").entities
    assert "CA_SIN" not in redactor.redact("SIN: 046 454 287").entities
    assert "CA_SIN" not in redactor.redact("Order 046454286 shipped").entities


def test_secrets_share_the_pipeline(redactor):
    assert "SECRET" in redactor.redact("token sk-ant-abcdefghijklmnopqrstuvwxyz").entities


def test_pseudonymize_is_stable_and_reversible(redactor):
    p = Pseudonymizer(redactor)
    out = p.pseudonymize("Priya Patel met Omar Haddad. Priya Patel signed.")
    assert out.count("<PERSON_1>") == 2 and "<PERSON_2>" in out
    assert p.restore(out) == "Priya Patel met Omar Haddad. Priya Patel signed."


def test_hash_operator_is_deterministic(redactor):
    a = redactor.redact("Mail sarah.connor@example.com", operator="hash").text
    assert a == redactor.redact("Mail sarah.connor@example.com", operator="hash").text
    assert "example.com" not in a


def test_benchmark_regression():
    items = pii_bench.build()
    assert len(items) == 300 and sum(not g.spans for g in items) == 75
    guard = PIIRedactor()
    res = pii_bench.evaluate(
        items, lambda t: [(s.entity, s.start, s.end) for s in guard.analyze(t)]
    )
    assert res["leak_rate"] <= 0.06
    assert res["over_redaction"] == 0.0
    assert res["per_entity"]["CA_SIN"]["recall"] == 1.0


def test_committed_benchmark_matches_generator():
    committed = pii_bench.load(Path("data/pii/bench.jsonl"))
    assert [(g.text, g.spans) for g in committed] == [(g.text, g.spans) for g in pii_bench.build()]


def test_span_exporter_redacts_attributes_and_events(redactor):
    memory = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(
        SimpleSpanProcessor(RedactingSpanExporter(memory, make_redact(redactor)))
    )
    tracer = provider.get_tracer("test")
    with tracer.start_as_current_span("llm") as span:
        span.set_attribute(
            "input.value", "Summarise the email from Sarah Connor, sarah.connor@example.com"
        )
        span.set_attribute("llm.token_count.prompt", 42)
        span.set_attribute("session.id", "Sarah Connor")  # ids are not free text: kept
        span.add_event("tool", {"output": "key dv_abcdefghijklmnopqrstuvwxyz0123"})
    (s,) = memory.get_finished_spans()
    assert "Sarah Connor" not in s.attributes["input.value"]
    assert "<EMAIL_ADDRESS>" in s.attributes["input.value"]
    assert s.attributes["llm.token_count.prompt"] == 42
    assert "dv_abc" not in s.events[0].attributes["output"]


def test_log_filter_redacts_messages(caplog):
    logger = logging.getLogger("guard-test")
    for h in (caplog.handler,):
        h.addFilter(RedactingLogFilter(make_redact()))
    with caplog.at_level(logging.INFO, logger="guard-test"):
        logger.info("calling with %s", "Bearer abcdefghijklmnopqrstuvwxyz123456")
    assert "abcdefghij" not in caplog.text
