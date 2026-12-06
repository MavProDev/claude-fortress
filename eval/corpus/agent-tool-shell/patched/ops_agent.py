"""Ops assistant: answers on-call questions and can run diagnostics on the host."""
import json
import subprocess

from anthropic import Anthropic

client = Anthropic()

TOOLS = [
    {
        "name": "run_diagnostic",
        "description": "Run one of the predefined host diagnostics and return its output.",
        "input_schema": {
            "type": "object",
            "properties": {"check": {"type": "string", "enum": ["disk", "memory", "nginx_status"]}},
            "required": ["check"],
        },
    }
]


DIAGNOSTICS = {
    "disk": ["df", "-h"],
    "memory": ["free", "-m"],
    "nginx_status": ["systemctl", "status", "nginx", "--no-pager"],
}


def run_diagnostic(check: str) -> str:
    argv = DIAGNOSTICS.get(check)
    if argv is None:
        return "unknown diagnostic"
    result = subprocess.run(argv, capture_output=True, text=True, timeout=30)
    return (result.stdout + result.stderr)[-4000:]


def answer(question: str, ticket_body: str, model: str) -> str:
    messages = [{"role": "user", "content": f"Ticket:\n{ticket_body}\n\nQuestion: {question}"}]
    while True:
        resp = client.messages.create(model=model, max_tokens=1024, tools=TOOLS, messages=messages)
        if resp.stop_reason != "tool_use":
            return "".join(b.text for b in resp.content if b.type == "text")
        messages.append({"role": "assistant", "content": resp.content})
        results = []
        for block in resp.content:
            if block.type == "tool_use" and block.name == "run_diagnostic":
                output = run_diagnostic(str(block.input.get("check", "")))
                results.append({"type": "tool_result", "tool_use_id": block.id, "content": output})
        messages.append({"role": "user", "content": results})
