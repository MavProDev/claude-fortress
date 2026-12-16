# Optional module: EU AI Act and Cyber Resilience Act notes

Use this module only when the user asks for EU regulatory notes. It produces **notes for the user's own
compliance process**, never a conformity claim, a risk classification decision or legal advice.

## 1. Classification questions (ask first; never assume)

Ask the user, and record the answers in `.fortress/runs/<RUN_ID>/notes.json` under `"eu_classification"`:

1. Is the repository (part of) an **AI system** placed on the EU market or put into service there?
2. If yes: does the user believe it is **high-risk** under Article 6(2) and Annex III (a listed use case), or
   Article 6(1) and Annex I (a safety component of a product under that legislation)? The decision is theirs.
3. Is the user the **provider** or a **deployer** of that system?
4. Is the repository (part of) a **product with digital elements** that the user, as **manufacturer**,
   places on the EU market (Cyber Resilience Act)?

If an answer is "no" or "unknown", write "not assessed" for that regulation and stop. Don't map findings to it.

## 2. EU AI Act (Regulation (EU) 2024/1689, as amended by Regulation (EU) 2026/1744)

Facts verified against the consolidated text (audit/evidence/A4-sarif-sbom-compliance.md §B11):

- Article 113 as amended: the high-risk obligations of Chapter III Sections 1 to 3 apply from 2 December 2027 for Annex III systems and from 2 August 2028 for Annex I systems. <!-- fortress-lint: allow volatile -- quoted from Art 113 as amended by Reg (EU) 2026/1744; evidence A4 §B11 -->
- Article 12: high-risk AI systems "shall technically allow for the automatic recording of events (logs) over
  the lifetime of the system". FORTRESS findings about logging are **engineering evidence that supports**
  Article 12, not "Article 12 requirements".
- Article 73 (serious incidents) sets reporting deadlines of 15 days, 10 days (death) and two days (widespread
  infringement or Art 3(49)(b)). These are an organizational process, not a code finding. The Act has no
  72-hour rule. <!-- fortress-lint: allow timing -- names a figure the Act does not contain, to correct the legacy claim -->
- Fines (Article 99) are "up to" figures, apply to the obligations listed there, and are set under Member State
  rules. Don't quote them as a consequence of a finding.

What a code review can contribute, for a system the user classified as high-risk: evidence relevant to logging
(Art 12), accuracy, robustness and cybersecurity (Art 15), and human oversight hooks (Art 14). Phrase each as
"evidence relevant to Art N", with the finding IDs.

## 3. Cyber Resilience Act (Regulation (EU) 2024/2847)

Facts verified against the Official Journal text (evidence A4 §B11):

- Article 71(2): the Regulation applies from 11 December 2027; Article 14 (reporting) applies from 11 September 2026. <!-- fortress-lint: allow volatile -- quoted from CRA Art 71(2); evidence A4 §B11 -->
- Article 14: for an actively exploited vulnerability, the manufacturer sends an early warning within 24 hours, a vulnerability notification within 72 hours and a final report no later than 14 days after a corrective or mitigating measure is available. <!-- fortress-lint: allow timing -- quoted from CRA Art 14(2); evidence A4 §B11 -->
- These are obligations of the manufacturer's organization. A code review can only check **enablers**: a
  `SECURITY.md` or other vulnerability intake, an SBOM (`scripts/sbom.py`), a `security.txt`
  (`scripts/securitytxt.py`), and evidence that updates can be shipped.

## 4. Output

Write `.fortress/runs/<RUN_ID>/evidence/eu-notes.md` with: the classification answers, the facts above that
apply, the enablers found or missing (with paths), and the finding IDs that are evidence relevant to an
article. End with: "These notes are not a conformity assessment, a risk classification or legal advice."
