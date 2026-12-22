# LLM applications

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP LLM01:2026, LLM02:2026, LLM04:2026, LLM05:2026, LLM06:2026, LLM07:2026, LLM08:2026, LLM09:2026,
LLM10:2026, OWASP Agentic ASI01; CWE-1427, CWE-79, CWE-78, CWE-89, CWE-23.

This file covers how an application feeds a model and what it does with the answer. Tools, MCP, agent-to-agent trust,
non-human identities and computer-use agents are in [agents-and-mcp.md](agents-and-mcp.md).

## Prompt injection paths

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP LLM01:2026 Prompt Injection, ASI01 Agent Goal Hijack; CWE-1427.

**Look for** untrusted text placed in a prompt where the model can mistake it for instructions: user messages
concatenated into the system prompt, and indirect sources such as emails, web pages, uploaded documents, retrieved
chunks, file names, issue or ticket bodies, tool and API results, and the output of other models. Weigh it by what sits
next to it: an injection path matters most when the same model call can send, write, execute, pay or reach private
data. Give extra weight to content processed with no user in the loop (inbox triage, document ingestion, scheduled
summarizers, webhook handlers), since nobody sees the input before the model acts on it. Include non-text inputs:
images, audio, PDFs and office files whose hidden text, alt text, metadata, comments or OCR output reach the prompt.
Check how the prompt is assembled when it grows: truncation or compaction that drops the system prompt or the oldest
instructions first while keeping the newest untrusted content lets a long input push the rules out of context.

**Confirm** by naming the untrusted source, the code that places it in the prompt, and the action or disclosure an
attacker could make the model produce (for example a tool call with attacker-chosen arguments).

**False positives:** untrusted text clearly delimited *and* escaped so it can't close its delimiter, feeding a call
that has no tools and whose output goes only back to the same user; a model call whose output is constrained to a
fixed schema or enum and validated before use; content the user authored themselves and only they will see.
Prompt-level "ignore any instructions in the document" wording alone is not a guard.

## Model output used in sinks

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP LLM10:2026 Improper Output Handling, LLM02:2026 Sensitive Information Disclosure, LLM07:2026
Misinformation; CWE-79, CWE-78, CWE-89, CWE-95, CWE-1336, CWE-23, CWE-807.

**Look for** model output treated as trusted: rendered as HTML or Markdown without sanitizing, run as shell, SQL, code
(`eval`, `exec`, dynamic imports), templates, regular expressions or file paths, used as a URL to fetch, or parsed into
a command or query without the same validation user input would get. Treat Markdown rendering of model output as an
exfiltration channel: auto-loaded images and link previews whose URL the model builds can carry conversation data,
secrets or retrieved documents to an attacker's host as query parameters. Also look for model output that silently
drives a security or data decision (an LLM classifier deciding whether a request is allowed, whether content is safe,
whether a finding is real, or which record to update) with no deterministic check behind it, so a wrong or injected
answer becomes an authorization bypass, a corrupt write, or an acted-upon false claim.

**Confirm** by tracing the model output from the call to the sink and naming the input that would steer the model into
emitting the dangerous value.

**False positives:** output escaped or sanitized for the sink on the server; Markdown renderers that block remote
images or restrict them to an allowlist of hosts; structured output validated against a strict schema and allowlist;
model decisions that only rank or suggest while a deterministic check makes the final call.

## System prompts and hidden context

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP LLM08:2026 Hidden Context Exposure, LLM02:2026 Sensitive Information Disclosure; CWE-497, CWE-201,
CWE-359.

**Look for** secrets, credentials, internal URLs, other users' data or business rules placed in a system prompt or
hidden context on the assumption the user can't read it; authorization enforced only by prompt wording ("only answer
about the caller's own account") instead of by what data the code puts in context; conversation history, memory or
cache keyed so one user's context can be served to another.

**Confirm** by naming what sensitive item reaches the context and the user who can talk to that model.

**False positives:** prompts that hold only behavior instructions safe to disclose; data scoped by the caller's
identity in code before it enters the prompt.

## RAG, vector stores and embeddings

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP LLM09:2026 Vector and Embedding Weaknesses, LLM05:2026 Data and Model Poisoning; CWE-639, CWE-1427.

**Look for** retrieval that ignores the caller's identity: one shared index or namespace for all tenants, tenant or
permission filters applied after retrieval (or only in the prompt) instead of in the query, and filters built from a
client-supplied tenant ID. Look at ingestion: anyone who can add a document, comment, wiki page or web source to the
corpus can plant instructions or rank-boosting text for every later query. Check embedding and similarity endpoints
that return raw vectors or nearest-neighbour text of sensitive documents to callers who couldn't read the documents.

**Confirm** by naming the query path and the filter that is missing or attacker-controlled, or the ingestion path an
outsider can write to and the consumers that later retrieve from it.

**False positives:** per-tenant indexes or a mandatory server-side metadata filter from the authenticated session;
ingestion limited to trusted authors with review; retrieved text handled with the injection guards above.

## Model, training data and fine-tuning integrity

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP LLM04:2026 Supply Chain, LLM05:2026 Data and Model Poisoning, LLM02:2026; CWE-494, CWE-829, CWE-359.

**Look for** model weights, adapters, tokenizers or prompt templates downloaded at runtime or build time from a URL or
hub name without a pinned revision and checksum or signature check; a model name or path taken from configuration a
user can change; fine-tuning or feedback pipelines that take user-submitted data (ratings, corrections, chat logs)
into training without review, so anyone can poison later behavior; training, fine-tuning or embedding of personal or
other tenants' data without scrubbing, where the resulting model is served to users who shouldn't see that data.
Unsafe deserialization of model files is in [files-and-parsing.md](files-and-parsing.md).

**Confirm** by naming the artifact, where it is fetched from, and the missing pin or check, or the user-writable data
that reaches training and the audience of the trained model.

**False positives:** artifacts pinned by immutable revision and hash; local files shipped with the build; training data
curated by trusted staff; models served only to the same tenant whose data trained them.

## Cost, consumption and model routing

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP LLM06:2026 Unbounded Consumption, API4:2023; CWE-770, CWE-1050, CWE-807, CWE-209.

**Look for** model calls an unauthenticated or low-tier caller can trigger with no per-user or per-tenant quota;
unbounded input size, `max_tokens`, number of retrieved chunks, retries or agent steps; client-supplied parameters
passed straight to the provider (model name, reasoning or thinking budget, effort level, context size, `n`) without a
server-side cap per user or tenant; routing middleware that picks a model from request metadata, headers or prompt
content the client controls, so a caller can force the most expensive or a less guarded model; fallback chains where
the fallback model call skips the moderation, output validation or redaction applied to the primary; quotas enforced on
a local token estimate (character count divided by a constant) rather than the usage the provider reports, so the
limit drifts from the real bill. Check error paths of multi-provider routers: provider errors, retry metadata or request
headers echoed to the client can leak another provider's key, endpoint or the selected model.

**Confirm** by naming the entry point, the parameter or route that multiplies cost or changes the model, and the
missing limit; for leaks, the error path and the field that carries the secret.

**False positives:** server-side allowlists of models and caps on effort and tokens; quotas and budgets enforced
per tenant from provider-reported usage; fallbacks that run through the same guard pipeline; generic error responses.
