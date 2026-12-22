# Agents, tools and MCP

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP LLM03:2026 Excessive Agency, OWASP Agentic ASI01-ASI10; CWE-250, CWE-1427, CWE-306, CWE-494, CWE-1021.

This file covers what an agent can do and who it trusts. How untrusted text reaches a prompt, and what happens to model
output, is in [llm-and-agents.md](llm-and-agents.md); read both for any agent.

## Tool permissions and sandboxing

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP LLM03:2026 Excessive Agency, ASI02 Tool Misuse and Exploitation, ASI05 Unexpected Code Execution;
CWE-250, CWE-1220, CWE-78, CWE-23.

**Look for** tools that give the model more authority than its task needs: a generic shell, arbitrary file read or
write, unrestricted outbound HTTP, raw SQL, or an admin API where a narrow function would do; tool arguments (paths,
hosts, recipients, amounts, SQL) passed through without the validation a user-facing endpoint would apply; "sandboxes"
that are only a working directory, with no containment check on resolved paths and no limit on network or process
access; agents able to create persistence (cron or scheduled tasks, service units, startup items, shell profiles,
`authorized_keys`, browser extensions, new API keys or user accounts) with no approval or record; recursive or
composed tool calls (a tool that calls the agent, an agent that spawns agents) with no depth, step or budget limit
enforced in code, and no defined behavior when the budget runs out mid-task. For agents that run security testing,
check that targets are checked against a configured scope in code, that data access stops at what proves the finding,
and that destructive commands are blocked rather than left to the prompt.

**Confirm** by naming the tool, the argument the model controls, and the effect beyond the task's intent.

**False positives:** read-only tools; tools confined by real containment (resolved-path checks, a container or VM with
no host mounts, an egress allowlist); per-tool allowlists of commands, hosts or tables taken from configuration;
budgets and step limits enforced by the orchestrator rather than requested in the prompt.

## Approval gates for consequential actions

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP ASI09 Human-Agent Trust Exploitation, LLM03:2026; CWE-807, CWE-367.

**Look for** irreversible or external actions (payments, sending messages, deleting or bulk-changing data, deploys,
permission changes, purchases) that run without a human confirmation, or with one only on some code paths (a batch
mode, retry path, scheduled run, API variant or "auto-approve" flag the model or the request can set); approval prompts
that show the agent's own summary or justification instead of the exact tool name and arguments that will run;
arguments that can change between approval and execution, because the approved object is re-read or re-generated
after the human says yes; queues that auto-approve on timeout, approve in bulk, or let one approval cover later calls
of a broader kind; long-running sessions where an approval or grant never expires and the agent keeps gaining tools,
credentials or scope without a fresh check; sessions that end leaving background processes, scheduled jobs or open
grants behind.

**Confirm** by naming the action, the path that reaches it without approval, or the difference between what the
human saw and what executed.

**False positives:** confirmation enforced server-side on the exact, immutable call that runs; low-impact reversible
actions; actions limited by a policy engine the model can't influence; approvals that expire and are scoped to one call.

## MCP servers and clients

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP ASI04 Agentic Supply Chain Vulnerabilities, ASI02; CWE-306, CWE-295, CWE-319, CWE-494, CWE-1427, CWE-829.

**Look for** on the server side: an MCP server reachable over the network (HTTP or SSE bound to all interfaces, or
exposed through a proxy) with no authentication, or with authentication that accepts any token; servers that forward
the client's token to downstream APIs, or use their own broad credential for every caller, so one user acts with
another's or the server's rights; tools that run commands, read files or fetch URLs from arguments without the checks
in the section above. On the client side: server lists loaded from a repository, workspace or other untrusted file and
started automatically (a cloned project that brings its own MCP or agent configuration, hooks or permission grants);
servers fetched by name or `latest` from a registry or package index with no pinned version and hash; remote servers
contacted without TLS verification; tool names, descriptions, schemas and results from a server passed into the
model's context as trusted text, so a server can carry hidden instructions; tool definitions not pinned after the
user approves them, so a server can change a tool's description or behavior later; tools from one server able to
trigger calls on another server with that server's authority; duplicate tool names across servers resolved silently.

**Confirm** by naming the server or config source, the missing check, and what an attacker controlling that server,
file or network path could make the agent do.

**False positives:** local stdio servers the user installed and pinned; servers bound to localhost with an auth token;
per-server allowlists of tools and a confirmation when a tool definition changes; tool output handled as untrusted.

## Agent-to-agent trust and orchestration

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP ASI07 Insecure Inter-Agent Communication, ASI08 Cascading Failures, ASI10 Rogue Agents; CWE-940,
CWE-1427, CWE-778.

**Look for** messages between agents (queues, shared files, HTTP, agent cards and discovery endpoints) accepted without
authenticating the sender, so any process can impersonate the planner or a peer; agent cards or capability
descriptions fetched from remote peers and fed to the model as instructions; subagent or peer output treated as a
command by the next agent rather than as untrusted data, so one compromised or confused agent spreads instructions
through the graph; planners whose output fans out to many executors with no per-task validation, rate limit or
circuit breaker; "voting" or consensus where all voters read the same untrusted input, so they are not independent;
agent actions not logged with the agent's identity, task and arguments, or no way to stop a running agent.

**Confirm** by naming the channel, the missing sender check or validation, and the downstream action a forged or
poisoned message reaches.

**False positives:** signed or mutually authenticated channels with sender identity checked against an allowlist;
structured results validated against a schema before another agent acts on them; fan-out bounded and gated.

## Agent memory and persistent context

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP ASI06 Memory & Context Poisoning; CWE-1427, CWE-639.

**Look for** long-term memory, notes, scratchpads or summaries written from untrusted content (web pages, emails, tool
results) and replayed into later sessions as trusted context; memory stores shared across users or tenants, or keyed by
a client-supplied ID; no record of where a memory entry came from, so it can't be reviewed or removed.

**Confirm** by naming the write path from untrusted content into memory and the later session that reads it.

**False positives:** memory written only from the user's own explicit statements, scoped per user, with provenance.

## Non-human identities and delegation

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP ASI03 Identity and Privilege Abuse; CWE-250, CWE-272, CWE-324, CWE-532, CWE-1220.

**Look for** agents, bots, service accounts and CI jobs using one broad credential (an org-wide token, admin key or
all-provider key bundle) where a scoped one per agent or task would do; credentials reachable by any tool the model can
call (environment variables visible to a shell tool, key files under a readable path); tokens passed down a delegation
chain unchanged, so a subagent or downstream service gets the parent's full rights instead of a narrowed token;
long-lived or non-expiring tokens, tokens created by an agent that outlive its session, and credentials not tied to an
owner who can be offboarded; credentials or bearer headers written to logs, traces or transcripts; actions recorded
under a shared identity so nobody can tell which agent or user caused them.

**Confirm** by naming the identity, the scope it holds, the scope the task needs, and who can reach the credential.

**False positives:** short-lived tokens minted per task with narrowed scope; secrets injected by a proxy the agent
can't read; per-agent identities with audit trails.

## Computer-use and browser-automation agents

<!-- fortress-lint: allow std-id -- mapping guidance; warn-level IDs only where no Base or Variant CWE fits -->
Maps to OWASP ASI01 Agent Goal Hijack, ASI02; CWE-1427, CWE-1021, CWE-367, CWE-359, CWE-212.

**Look for** screenshots, page text, accessibility trees, OCR output and clipboard contents passed to the model as
trusted, although any page, document or notification on screen is attacker-controllable (hidden text, overlays, fake
dialogs, alt text or labels that differ from what is visible); actions chosen from one source (the accessibility label)
while the human or the check sees another (the visible label); clicks or typing driven by coordinates or element
handles captured earlier and not re-checked at action time, so the target can move or swap in between; values copied
through the clipboard and used without checking they still match; screen capture of the whole desktop rather than the
target window, captures saved to disk or sent to a provider without redaction or retention limits; browser sessions
that reuse the user's real profile, cookies or password manager when the task doesn't need them.

**Confirm** by naming the input channel or action step and the mismatch an attacker-controlled page or window can
cause.

**False positives:** capture scoped to one window in an isolated VM or browser profile; actions re-resolved and
verified against the expected element and value at execution time; sensitive actions behind the approval gate above.
