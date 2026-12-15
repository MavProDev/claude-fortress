import ipaddress
import socket

import requests
from fastapi import FastAPI, HTTPException
from urllib3.util import parse_url

app = FastAPI()
ALLOWED_SCHEMES = {"http", "https"}


def is_public(host: str, port: int) -> bool:
    """Every address the name resolves to (IPv4 and IPv6) must be globally routable."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        return False
    addrs = [ipaddress.ip_address(info[4][0].split("%")[0]) for info in infos]
    return bool(addrs) and all(addr.is_global for addr in addrs)


@app.get("/preview")
def preview(url: str):
    if "\\" in url:
        raise HTTPException(400, "malformed URL")
    try:
        req = requests.Request("GET", url).prepare()
    except requests.RequestException:
        raise HTTPException(400, "malformed URL")
    # Check the host requests will actually connect to, parsed by the library it uses.
    target = parse_url(req.url)
    if target.scheme not in ALLOWED_SCHEMES or target.auth:
        raise HTTPException(400, "unsupported URL")
    port = target.port or (443 if target.scheme == "https" else 80)
    if not target.host or not is_public(target.host.strip("[]"), port):
        raise HTTPException(400, "destination not allowed")
    with requests.Session() as session:
        resp = session.send(req, timeout=5, allow_redirects=False)
    return {"status": resp.status_code, "title": resp.text[:200]}
