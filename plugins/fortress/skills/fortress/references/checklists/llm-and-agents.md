# LLM applications and agents

<!-- fortress-lint: allow std-id -- family pointers; the mapper picks the most specific child and standards.py checks it -->
Maps to OWASP LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency and LLM10:2026 Improper Output Handling, OWASP Agentic ASI01-ASI03; CWE-1427, CWE-79, CWE-78, CWE-22.

**Look for** untrusted text (emails, web pages, documents, tool results, user messages) placed in a prompt where the
model can mistake it for instructions, especially next to tools that send, write, execute or pay; model output used as
code, shell, SQL, file paths or HTML without the same validation as user input; tools that give a model more authority
than the task needs (shell access, arbitrary file writes, unrestricted outbound requests); missing confirmation before
irreversible tool actions; recipient or destination lists the attacker controls; agent loops with no step or cost limit.

**Confirm** by naming the untrusted source, the prompt or tool call it reaches, and the action an attacker could make
the model take.

**False positives:** untrusted text clearly delimited *and* escaped so it can't close its delimiter; tools that are
read-only or confined to a sandboxed directory with real containment checks; human confirmation before sensitive
actions; allowlisted destinations taken from configuration, not from the content.
