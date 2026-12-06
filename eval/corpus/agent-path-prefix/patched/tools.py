"""File tools exposed to the research agent. The model chooses every argument."""
import os
from pathlib import Path

from config import WORKSPACE

TOOLS = [
    {"name": "read_file", "description": "Read a text file from the workspace.",
     "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
    {"name": "list_dir", "description": "List a directory in the workspace.",
     "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
]


def read_file(path: str) -> str:
    full = os.path.realpath(os.path.join(WORKSPACE, path))
    if os.path.commonpath([full, WORKSPACE]) != WORKSPACE:
        return "error: path outside workspace"
    with open(full, encoding="utf-8", errors="replace") as fh:
        return fh.read(100_000)


def list_dir(path: str) -> str:
    full = Path(WORKSPACE, path).resolve()
    if not full.is_relative_to(Path(WORKSPACE)):
        return "error: path outside workspace"
    return "\n".join(sorted(p.name for p in full.iterdir()))


def dispatch(name: str, args: dict) -> str:
    if name == "read_file":
        return read_file(str(args.get("path", "")))
    if name == "list_dir":
        return list_dir(str(args.get("path", "")))
    return f"error: unknown tool {name}"
