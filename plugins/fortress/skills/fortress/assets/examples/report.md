# FORTRESS findings report

## Run

- Run ID: `20261216T090000Z`; mode: full; FORTRESS 2.0.0-alpha.1
- Repository: `example-app` (not a git repository or commit unknown)
- Scope: the whole repository
- Started 2026-12-16T09:00:00Z; ended 2026-12-16T09:40:00Z (system clock)
- Tool inventory: preflight.json missing
- Dependency lookup (OSV): not run

## Counts

- This run vs. the store: new 4, re-confirmed 0, not-re-confirmed 0, fixed 0
- Store by verdict: confirmed 2, needs-review 1, rejected 1

## Findings

| ID | Title | Location | CWE | CVSS 4.0 | Verdict | Re-run |
|---|---|---|---|---|---|---|
| FTR-0001 | SQL injection in GET /notes search | `notes_api.py:15` | CWE-89 | 9.3 Critical | confirmed (high) | new |
| FTR-0003 | Model-chosen shell command from ticket text runs with shell=True | `summarizer.py:8` | CWE-78 | 9.3 Critical | needs-review (medium) | new |
| FTR-0002 | Hard-coded JWT signing key | `notes_api.py:8` | CWE-321 | 9.1 Critical | confirmed (high) | new |

### FTR-0001: SQL injection in GET /notes search

Query parameter q (request.args) is concatenated into a LIKE clause and executed; no parameter binding.

Evidence (`notes_api.py` line 15):

```
rows = db.execute("SELECT id, body FROM notes WHERE body LIKE '%" + term + "%'").fetchall()
```

Verifier: confirmed (high). GET /notes is unauthenticated; term comes from request.args and reaches db.execute unchanged; no escaping or binding on the path.

Evidence relevant to: nist_800_171: 3.13.2; nist_800_53: SI-10; owasp: A05:2025; ssdf: PW.5.1

Remediation: Use a bound parameter: execute("... LIKE ?", (f"%{term}%",)).

### FTR-0003: Model-chosen shell command from ticket text runs with shell=True

Ticket text goes into the prompt; the last line of the model's reply is run in a shell.

Evidence (`summarizer.py` line 8):

```
return subprocess.run(command, shell=True, capture_output=True, text=True).stdout
```

Verifier: needs-review (medium). The path from ticket_text to the shell is direct, but nothing in the repository shows who can submit tickets.

Evidence relevant to: nist_800_53: CM-7; owasp: LLM01:2026

### FTR-0002: Hard-coded JWT signing key

The HS256 signing key for session tokens is a constant in source, so anyone with the code can mint tokens.

Evidence: `notes_api.py` line 8 (snippet withheld: it may contain a secret).

Verifier: confirmed (high). SIGNING_KEY is used by jwt.encode in /login; it is not read from configuration or a secret store.

Evidence relevant to: nist_800_171: 3.13.10; nist_800_53: IA-5; owasp: A04:2025

Remediation: Load the key from a secret store at startup and rotate the current value.

## Needs a person

- Confirm the CVSS vectors of 3 scored finding(s): FTR-0001, FTR-0002, FTR-0003
- Confirm AIVSS values: FTR-0003 (provisional, reassess by 2027-03-16)
- Decide needs-review findings: FTR-0003

## Rejected candidates

1 rejected by the verifier (kept in the store):

- FTR-0004: Unbounded split on ticket text. Linear in input size with no amplification; not a denial-of-service weakness.

## Dependencies (OSV)

No dependency results (see Run).

## Didn't run or incomplete

- other: No SBOM: no generator present

## Limits

- Results come from an AI-assisted review and can miss issues; a clean result is not proof of security.
- Standards mappings are evidence relevant to a control or requirement, never a determination that it is met or not met.
- CVSS 4.0 and AIVSS values are computed by scripts from vectors a model proposed; a person should confirm the vectors before relying on the scores.
