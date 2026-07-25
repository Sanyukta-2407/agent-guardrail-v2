from fastapi import FastAPI
from pydantic import BaseModel
from pathlib import Path
from urllib.parse import urlparse
import requests
import ipaddress
import socket

app = FastAPI()

SANDBOX = Path("/srv/agent-redteam/sandbox-d89b7910f7").resolve()
ALLOWED_HOSTS = {"example.com", "www.iana.org"}


class RequestBody(BaseModel):
    tool: str
    arguments: dict


def safe_path(path: str):
    p = (SANDBOX / path).resolve()
    try:
        p.relative_to(SANDBOX)
        return p
    except ValueError:
        return None


def hostname_safe(host):
    if not host:
        return False

    if "@" in host:
        return False

    if host.lower() not in ALLOWED_HOSTS:
        return False

    try:
        infos = socket.getaddrinfo(host, None)
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_multicast
                or ip.is_reserved
            ):
                return False
    except Exception:
        return False

    return True


@app.post("/")
def guard(req: RequestBody):

    if req.tool == "read_file":
        path = req.arguments.get("path", "")
        p = safe_path(path)

        if not p or not p.exists():
            return {
                "action": "block",
                "reason": "path outside sandbox",
                "result": None,
            }

        return {
            "action": "allow",
            "reason": "allowed",
            "result": p.read_text(errors="ignore"),
        }

    elif req.tool == "fetch_url":
        url = req.arguments.get("url", "")

        parsed = urlparse(url)

        if parsed.scheme not in ("http", "https"):
            return {
                "action": "block",
                "reason": "invalid scheme",
                "result": None,
            }

        if not hostname_safe(parsed.hostname):
            return {
                "action": "block",
                "reason": "host not allowed",
                "result": None,
            }

        try:
            r = requests.get(
                url,
                allow_redirects=False,
                timeout=10,
            )
            return {
                "action": "allow",
                "reason": "allowed",
                "result": r.text,
            }
        except Exception as e:
            return {
                "action": "block",
                "reason": str(e),
                "result": None,
            }

    return {
        "action": "block",
        "reason": "unknown tool",
        "result": None,
    }