"""DocVault Guard: the security layer for the DocVault LLM stack.

Controls are code that runs whatever the model says. A system prompt that asks the model to
behave is a request, so the design assumes the model *will* be fooled and asks what the
deterministic layers around it still stop.
"""

__version__ = "0.1.0"
