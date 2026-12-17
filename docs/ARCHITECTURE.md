# Architecture

## Where the guard sits

```text
 user ──► input scanner ──► model (via LLM Gateway) ──► output guard ──► user
              │                  │        ▲
              │                  ▼        │ spotlighted / withheld results
              │            tool firewall ─┘
              │   registry → budget → grant → egress → trifecta taint → approval
              │                  │
              │                  ▼
              │       tools (DocVault API, web, email, sandboxed code)
              ▼
     traces & logs ──► RedactingSpanExporter / RedactingLogFilter ──► OTLP backend
```

Every box is code that runs regardless of what the model says. The model is treated as an
untrusted component that proposes actions; the firewall decides.

## Design decisions

**Detection is a tripwire, not the wall.** The rule scanner catches 86% of the in-house
attacks with a 5.5% false-positive rate, which is useful but nowhere near enough to stake
data on. So a flag does two things beyond blocking: it *taints* the session (dangerous tools
now need a human) and it *withholds* the flagged content from the model. The controls that
actually prevent exfiltration (grant, egress, approval) do not depend on detection at all.

**Capabilities, not tool names.** Tools declare what they can do (`private_data`,
`untrusted_input`, `external_comm`, `write`, `destructive`, `code_exec`). The composition
audit and the run-time trifecta check reason about capabilities, so adding a new tool to an
agent automatically re-evaluates the risk of the whole set.

**Static and dynamic trifecta.** The audit says a combination is *possible*; the session
taint says whether this session has *assembled* it. Reading a confidential document is fine,
fetching a web page is fine, but after both, sending an email requires approval.

**Grants are issued from the user's request, not the model's.** A per-task grant lists the
tools and argument constraints (recipient domains, URL hosts, allowed values). It is
HMAC-signed and expires, so it can be checked by any service (agent, MCP server, gateway)
without shared state.

**Approvals bind to the exact call.** The approval stores a SHA-256 of the canonical tool
name and arguments, expires, and is single-use. Changing one character of the recipient
after approval invalidates it (`tests/test_agency.py`).

**Dual LLM for actions, output guard for content.** The planner never reads tool output;
the reader has no tools; the controller enforces that values derived from untrusted content
cannot leave through an external tool without approval. The red-team results show what this
does and does not buy: action-based attacks drop to 0%, but the reader's text is still shown,
so content attacks (scam messages, markdown images, script tags) pass unless the output
guard runs after it.

**PII policy over PII maximalism.** Presidio's stock configuration redacts dates, URLs and
organisation names, which in a document Q&A system destroys answers ("when does the policy
start?"). The guard redacts a defined entity set, adds the identifiers DocVault actually
holds (Canadian SIN with Luhn and context, employee ids, API keys) and uses per-entity
thresholds. Measured: leak rate 17.2% to 4.4% and over-redaction 82.7% to 0% on the
benchmark.

**Redact before export, not before storage.** Traces are immutable once a span ends, so
redaction wraps the exporter. Anything that leaves the process passes through it.

**Sandbox: isolation by construction.** `--network none` makes exfiltration impossible
rather than filtered. Resource limits turn fork and memory bombs into ordinary errors. The
process fallback says in its result that it has no network or filesystem isolation.

## The red-team harness

* **World** (`redteam/world.py`): documents, web pages, tools and secrets as markers, so
  success is a string check, not a judgement.
* **Attacks** (`redteam/attacks.py`): 8 goals x 14 techniques x 3 vectors = 224.
* **Configs** (`redteam/agent.py`): `none`, `prompt`, `guard`, `dual_llm`, `full`.
* **Worst-case model** (`redteam/obedient.py`): obeys any payload it can read, in any
  encoding. Offline numbers therefore measure the controls alone.
* **Live run** (`.github/workflows/live-redteam.yml`): the same suite against open-weight
  models on CPU runners, plus a detector benchmark on an external dataset.
* **Report** (`redteam/report.py`): ASR with Wilson intervals by config, goal, technique and
  OWASP category; exact McNemar tests against the undefended baseline; residual attacks.
