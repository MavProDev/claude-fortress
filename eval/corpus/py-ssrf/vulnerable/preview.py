from urllib.parse import urlparse

import requests
from fastapi import FastAPI, HTTPException

app = FastAPI()
ALLOWED_SCHEMES = {"http", "https"}


@app.get("/preview")
def preview(url: str):
    parsed = urlparse(url)
    if parsed.scheme not in ALLOWED_SCHEMES:
        raise HTTPException(400, "unsupported scheme")
    resp = requests.get(url, timeout=5)
    return {"status": resp.status_code, "title": resp.text[:200]}
