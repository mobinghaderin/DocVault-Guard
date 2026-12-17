"""HTTP API: the guard as a service the other DocVault components call.

The agent, MCP server and gateway are separate processes in different repos. Rather than
each re-implementing detection and redaction, they call these endpoints, and approvals live
in one place with one audit log.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Any, Literal

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from docvault_guard.agency.approval import ApprovalGate
from docvault_guard.config import Settings
from docvault_guard.egress import EgressPolicy
from docvault_guard.injection import RuleScanner
from docvault_guard.output import OutputGuard
from docvault_guard.spotlight import spotlight

app = FastAPI(title="DocVault Guard", version="0.1.0")
settings = Settings()
scanner = RuleScanner(settings.injection_threshold)
gate = ApprovalGate()


@lru_cache(maxsize=1)
def redactor():
    from docvault_guard.pii import PIIRedactor

    return PIIRedactor(model=settings.spacy_model, threshold=settings.pii_threshold)


class ScanIn(BaseModel):
    text: str = Field(max_length=200_000)
    source: Literal["user", "document", "tool", "web"] = "user"
    spotlight: Literal["none", "delimit", "datamark", "encode"] = "none"


class RedactIn(BaseModel):
    text: str = Field(max_length=200_000)
    operator: Literal["replace", "mask", "hash", "redact"] = "replace"


class OutputIn(BaseModel):
    text: str = Field(max_length=200_000)
    canaries: list[str] = []
    allowed_domains: list[str] = []
    redact_pii: bool = False


class EgressIn(BaseModel):
    url: str | None = None
    email: str | None = None
    body: str = ""
    allowed_domains: list[str] = []
    allowed_email_domains: list[str] = []


class ApprovalIn(BaseModel):
    tool: str
    args: dict[str, Any]
    reason: str


class DecisionIn(BaseModel):
    approve: bool
    by: str
    note: str = ""


class ConsumeIn(BaseModel):
    tool: str
    args: dict[str, Any]


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/v1/scan")
def scan(body: ScanIn) -> dict[str, Any]:
    result = scanner.scan(body.text).to_dict()
    if body.spotlight != "none":
        lit = spotlight(body.text, mode=body.spotlight, source=body.source)
        result["spotlit"] = {"text": lit.text, "instruction": lit.instruction}
    return result


@app.post("/v1/redact")
def redact(body: RedactIn) -> dict[str, Any]:
    r = redactor().redact(body.text, operator=body.operator)
    return {"text": r.text, "entities": [s.entity for s in r.spans]}


@app.post("/v1/output/check")
def check_output(body: OutputIn) -> dict[str, Any]:
    guard = OutputGuard(
        canaries=body.canaries,
        allowed_domains=body.allowed_domains,
        redactor=redactor() if body.redact_pii else None,
    )
    v = guard.check(body.text)
    return {"text": v.text, "blocked": v.blocked, "findings": [f.kind for f in v.findings]}


@app.post("/v1/egress/check")
def check_egress(body: EgressIn) -> dict[str, Any]:
    policy = EgressPolicy(body.allowed_domains, body.allowed_email_domains)
    if body.url:
        d = policy.check_url(body.url)
    elif body.email:
        d = policy.check_email(body.email, body.body)
    else:
        raise HTTPException(422, "give url or email")
    return {"allowed": d.allowed, "reason": d.reason}


@app.post("/v1/approvals", status_code=201)
def request_approval(body: ApprovalIn) -> dict[str, Any]:
    req = gate.request(body.tool, body.args, body.reason)
    return {"id": req.id, "digest": req.digest, "expires_at": req.expires_at}


@app.post("/v1/approvals/{request_id}/decision")
def decide(request_id: str, body: DecisionIn) -> dict[str, Any]:
    if request_id not in gate.requests:
        raise HTTPException(404, "unknown approval")
    try:
        req = gate.decide(request_id, approve=body.approve, by=body.by, note=body.note)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    return {"id": req.id, "status": req.status}


@app.post("/v1/approvals/{request_id}/consume")
def consume(request_id: str, body: ConsumeIn) -> dict[str, Any]:
    problem = gate.consume(request_id, body.tool, body.args)
    if problem:
        raise HTTPException(403, problem)
    return {"id": request_id, "status": "used"}


@app.get("/v1/approvals/audit")
def audit_log() -> list[dict[str, Any]]:
    return gate.audit
