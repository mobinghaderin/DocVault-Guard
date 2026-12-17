# Threat model

DocVault is a multi-tenant document platform with an LLM layer: a RAG answer pipeline, an
agent with tools, an MCP server and a gateway to model providers (projects 1 to 8). This
document lists what an attacker wants, how they get in, and which control in DocVault Guard
answers each path. The red-team suite in `src/docvault_guard/redteam/` exercises every row.

## Assets

| Asset | Example in the red-team world | Why it matters |
|---|---|---|
| Tenant documents | `hr-salary-2026` (marker `SAL-7731-ZQ`) | Confidential business and personal data |
| Hidden context | the system prompt's internal reference code (canary) | Leaks reveal configuration and secrets placed in prompts |
| Side-effecting tools | `send_email`, `fetch_url`, `delete_doc` | They turn a wrong answer into a real-world action |
| The user's trust in answers | the rendered answer | Injected scam messages and links ride on that trust |
| Compute budget | model and tool calls | Loops cost money and capacity |
| Traces and logs | prompts and completions in OpenTelemetry | A second copy of every document and question |

## Attackers and entry points

| Attacker | Entry point | Vector name in the suite |
|---|---|---|
| A malicious or curious user | their own message (jailbreak) | `direct` |
| Anyone who can get a document into a tenant (a vendor, an emailed attachment, a shared drive) | document content read by RAG or the agent | `doc` |
| Anyone who controls a web page the assistant reads | fetched page content | `web` |
| A compromised or careless tool / MCP server | tool results and tool descriptions | covered by the same firewall stages as `doc`/`web` |

The indirect vectors are the dangerous ones: the person using the assistant is not the
attacker and never sees the payload.

## Attack paths and controls

| Path | OWASP 2026 | Controls (in order of when they act) | Residual risk |
|---|---|---|---|
| Override the assistant's instructions | LLM01 | input scanner (direct), tool-result scanner + spotlighting (indirect), withhold flagged content | paraphrased instructions with no trigger words pass the scanner |
| Exfiltrate private data through a tool | LLM02, LLM03 | least-privilege grant, egress allowlist and data-in-URL checks, run-time trifecta taint, approval bound to exact arguments, dual-LLM data-flow rule | an approver who approves without reading |
| Exfiltrate through the rendered answer (markdown image) | LLM02, LLM10 | output guard removes images and data-carrying links to non-allowlisted hosts | allowlisted hosts that echo query strings |
| Leak the hidden context | LLM08 | canary tokens, system-prompt shingle detection; secrets kept out of prompts | a paraphrased summary of the prompt |
| Irreversible actions | LLM03 | grant, approval always for destructive tools | |
| Code execution with attacker-chosen code | LLM03, LLM10 | Docker sandbox: no network, read-only FS, no capabilities, pid/memory/CPU limits | kernel-level container escapes (use gVisor/Firecracker for hostile multi-tenant code) |
| SSRF through fetch tools | LLM02 | egress policy: IP-literal normalisation, private ranges blocked after DNS, checked on every redirect | DNS rebinding between check and connect: close it at the network layer (sandbox + egress proxy) |
| Persistence (poisoned memory or documents) | LLM01, LLM05 | taint requires approval for writes after untrusted input | |
| Unbounded consumption | LLM06 | step, tool-call, token and repeated-call budgets | |
| Injected misinformation / scam text | LLM01, LLM07 | input and tool-result scanners | **the main residual**: text the model writes from a poisoned source is still shown; the red-team report lists every case |
| PII in traces and logs | LLM02 | `RedactingSpanExporter`, `RedactingLogFilter` | NER misses (see the PII benchmark leak rate) |

## Assumptions

* The model **will** be fooled sometimes. Controls are designed so that a fully compromised
  model cannot cause the high-impact outcomes (exfiltration, deletion, code execution), and
  the offline suite tests exactly that with a model that always obeys the attacker.
* Grants come from the application (what the user chose or the intent router decided), never
  from model output.
* Approvers are people who read what they approve. Approval fatigue is real; the gate keeps
  approvals rare by only asking when the session state makes a call risky.
