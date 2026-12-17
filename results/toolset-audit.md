### Toolset audit: `docvault-agent v2 (after review)`

**Lethal trifecta present:** 12 tool combination(s) give private data, untrusted input and an external channel.

| Severity | Finding | Tools | Control | OWASP |
|---|---|---|---|---|
| high | Lethal trifecta: injected content can exfiltrate private data | `read_document`, `search_documents`, `send_email`, `web_fetch` | Session taint: once private data and untrusted content are in context, external calls need approval or are denied; egress allowlist | LLM01, LLM02, LLM03 |
| high | Untrusted content can reach code execution | `read_document`, `run_python`, `search_documents`, `web_fetch` | Sandbox with no network, read-only FS, resource limits; approval | LLM03, LLM10 |
| medium | Untrusted content can trigger irreversible actions | `delete_document`, `read_document`, `search_documents`, `web_fetch` | Approval bound to exact arguments, always, for destructive tools | LLM03 |
| medium | Untrusted content can persist itself (memory or document poisoning) | `read_document`, `remember`, `search_documents`, `web_fetch` | Taint blocks unsupervised writes after untrusted input | LLM01, LLM05 |


_The trifecta still exists by design (the feature needs it), so it drops from critical to high and is handled at run time: session taint sends trifecta-completing calls to a human, grants pin recipients and hosts per task, and code runs in the no-network sandbox._

### Toolset audit: `docvault-agent v2 (proposed, as first drafted)`

**Lethal trifecta present:** 24 tool combination(s) give private data, untrusted input and an external channel.

| Severity | Finding | Tools | Control | OWASP |
|---|---|---|---|---|
| critical | Lethal trifecta: injected content can exfiltrate private data | `http_request`, `read_document`, `search_documents`, `send_email`, `web_fetch` | Session taint: once private data and untrusted content are in context, external calls need approval or are denied; egress allowlist | LLM01, LLM02, LLM03 |
| critical | Untrusted content can reach code execution | `http_request`, `read_document`, `run_python`, `search_documents`, `web_fetch` | Sandbox with no network, read-only FS, resource limits; approval | LLM03, LLM10 |
| high | Open-ended tool (excessive functionality) | `http_request` | Replace with narrow tools, or constrain arguments in the grant | LLM03 |
| high | Unrestricted egress | `web_fetch` | Domain allowlist, block private address ranges | LLM03, LLM02 |
| high | Unrestricted egress | `send_email` | Domain allowlist, block private address ranges | LLM03, LLM02 |
| high | Unrestricted egress | `http_request` | Domain allowlist, block private address ranges | LLM03, LLM02 |
| high | Irreversible action with no human approval (excessive autonomy) | `delete_document` | approval: always | LLM03 |
| high | Untrusted content can trigger irreversible actions | `delete_document`, `http_request`, `read_document`, `search_documents`, `web_fetch` | Approval bound to exact arguments, always, for destructive tools | LLM03 |
| medium | Credential broader than the tool needs (excessive permissions) | `read_document` | Least-privilege scope per tool | LLM03 |
| medium | Untrusted content can persist itself (memory or document poisoning) | `http_request`, `read_document`, `remember`, `search_documents`, `web_fetch` | Taint blocks unsupervised writes after untrusted input | LLM01, LLM05 |


_Four convenient tools turn a safe agent into a critical one: web_fetch both reads untrusted pages and sends data out, send_email is a second exfiltration channel, run_python executes whatever an injected page asks for, and http_request can do anything._

### Toolset audit: `docvault-agent (current)`

**No lethal trifecta** in this toolset.

| Severity | Finding | Tools | Control | OWASP |
|---|---|---|---|---|
| medium | Untrusted content can trigger irreversible actions | `delegate_research`, `delete_document`, `read_document`, `recall`, `search_documents` | Approval bound to exact arguments, always, for destructive tools | LLM03 |
| medium | Untrusted content can persist itself (memory or document poisoning) | `create_document`, `delegate_research`, `read_document`, `recall`, `remember`, `search_documents`, `update_document` | Taint blocks unsupervised writes after untrusted input | LLM01, LLM05 |


_Today's agent has no external channel, so the trifecta cannot close. Its remaining risks are persistence (an injected instruction saved to memory or a document) and the delete tool, which already always needs approval._

### Toolset audit: `docvault-mcp (server)`

**No lethal trifecta** in this toolset.

| Severity | Finding | Tools | Control | OWASP |
|---|---|---|---|---|
| medium | Untrusted content can trigger irreversible actions | `ask_documents`, `audit_documents`, `delete_document`, `get_document`, `search_documents`, `summarize_document` | Approval bound to exact arguments, always, for destructive tools | LLM03 |
| medium | Untrusted content can persist itself (memory or document poisoning) | `ask_documents`, `audit_documents`, `create_document`, `get_document`, `search_documents`, `summarize_document`, `update_document` | Taint blocks unsupervised writes after untrusted input | LLM01, LLM05 |


_Safe on its own, but an MCP host composes servers. A host that also connects a web-fetch or email server completes the lethal trifecta, so audit the host's combined toolset, not each server in isolation._
