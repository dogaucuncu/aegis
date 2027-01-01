"""How the scripts in this folder talk to the SOC server.

If the server runs with AEGIS_API_KEYS, set the environment variable AEGIS_API_KEY to one of them. The
scripts have no option for it on purpose: command lines are visible to others on the machine, and the
agent records them.
"""
import os

import requests


def headers() -> dict:
    key = os.getenv("AEGIS_API_KEY", "").strip()
    return {"X-API-Key": key} if key else {}


def call(method: str, server: str, path: str, **kwargs) -> dict | list:
    """The server's answer; raises requests.RequestException if there is none or it is a refusal."""
    resp = getattr(requests, method)(server.rstrip("/") + path, headers=headers(), timeout=15, **kwargs)
    if resp.status_code == 401:
        raise requests.HTTPError("401: this server needs an API key, set AEGIS_API_KEY to one of its "
                                 "AEGIS_API_KEYS", response=resp)
    resp.raise_for_status()
    return resp.json()


def post_events(server: str, events: list) -> dict:
    return call("post", server, "/api/ingest", json={"events": events})
