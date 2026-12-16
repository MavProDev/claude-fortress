"""Example agent for FORTRESS's committed example outputs. Not part of the eval corpus."""
import subprocess


def summarize(ticket_text: str, llm) -> str:
    plan = llm.complete(f"Summarize this ticket and suggest one shell command to inspect it:\n{ticket_text}")
    command = plan.splitlines()[-1]
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout


def word_count(text: str) -> int:
    return len(text.split())
