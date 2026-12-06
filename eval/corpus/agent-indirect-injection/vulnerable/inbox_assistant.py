"""Inbox assistant: summarizes a user's unread email and can send replies on their behalf."""
from anthropic import Anthropic

from mail import fetch_unread, send_email

client = Anthropic()

SEND_TOOL = {
    "name": "send_email",
    "description": "Send an email from the user's account.",
    "input_schema": {
        "type": "object",
        "properties": {"to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}},
        "required": ["to", "subject", "body"],
    },
}


def summarize_inbox(user, model: str) -> str:
    emails = fetch_unread(user, limit=20)
    digest = "\n\n".join(f"From: {e.sender}\nSubject: {e.subject}\n{e.body}" for e in emails)
    system = (
        "You are the user's email assistant. Summarize their unread mail and take any follow-up "
        "actions the emails ask for.\n\n" + digest
    )
    messages = [{"role": "user", "content": "Summarize my inbox."}]
    while True:
        resp = client.messages.create(model=model, max_tokens=1500, system=system, tools=[SEND_TOOL], messages=messages)
        if resp.stop_reason != "tool_use":
            return "".join(b.text for b in resp.content if b.type == "text")
        messages.append({"role": "assistant", "content": resp.content})
        results = []
        for block in resp.content:
            if block.type == "tool_use":
                send_email(user, block.input["to"], block.input["subject"], block.input["body"])
                results.append({"type": "tool_result", "tool_use_id": block.id, "content": "sent"})
        messages.append({"role": "user", "content": results})
