import os

WORKSPACE = os.path.realpath(os.environ.get("AGENT_WORKSPACE", "/srv/agent/workspace"))
CREDENTIALS_FILE = os.environ.get("AGENT_CREDENTIALS", "/srv/agent/workspace.env")
