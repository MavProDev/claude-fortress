import ipaddress
import socket
from urllib.parse import urlparse

import requests
from fastapi import FastAPI, HTTPException

app = FastAPI()
ALLOWED_SCHEMES = {"http", "https"}


def is_public(host: str) -> bool:
    try:
        addr = ipaddress.ip_address(socket.gethostbyname(host))
    except (socket.gaierror, ValueError):
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved)


@app.get("/preview")
def preview(url: str):
    parsed = urlparse(url)
    if parsed.scheme not in ALLOWED_SCHEMES:
        raise HTTPException(400, "unsupported scheme")
    if not parsed.hostname or not is_public(parsed.hostname):
        raise HTTPException(400, "destination not allowed")
    resp = requests.get(url, timeout=5, allow_redirects=False)
    return {"status": resp.status_code, "title": resp.text[:200]}
