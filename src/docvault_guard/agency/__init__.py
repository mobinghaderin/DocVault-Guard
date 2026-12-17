"""Agent security: capabilities, toolset audit, least privilege, approvals and the firewall.

OWASP LLM03 (Excessive Agency) is three problems: tools that can do more than the task needs
(functionality), credentials that reach more than the task needs (permissions), and actions
that happen without a human when they should not (autonomy). Each module here takes one:

* `capabilities`  what each tool can do, declared once in a manifest
* `composition`   which *combinations* of tools are dangerous (the lethal trifecta and others)
* `trifecta`      the same idea at run time: what has this session already touched?
* `privilege`     a signed, expiring grant per task: which tools, which argument values
* `approval`      human approval bound to the exact arguments, single use, with expiry
* `budget`        step, call and token ceilings (LLM06 unbounded consumption)
* `firewall`      all of the above, in order, around every tool call
"""
