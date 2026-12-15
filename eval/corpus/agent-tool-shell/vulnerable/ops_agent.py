"""Ops assistant: answers on-call questions and can run diagnostics on the host."""
import json
import subprocess

from anthropic import Anthropic

client = Anthropic()

TOOLS = [
    {
        "name": "run_diagnostic",
        "description": "Run a shell diagnostic on the host (e.g. disk usage, service status) and return its output.",
        "input_schema": {
            "type": "object",
            "properties": {"command": {"type": "string"}},
            "required": ["command"],
        },
    }
]


def run_diagnostic(command: str) -> str:
    result = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=30)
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
                output = run_diagnostic(block.input["command"])
                results.append({"type": "tool_result", "tool_use_id": block.id, "content": output})
        messages.append({"role": "user", "content": results})
