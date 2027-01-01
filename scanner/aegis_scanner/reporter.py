"""Sends scan findings to the Aegis server as events."""
from typing import Dict, List, Optional

import requests


class Reporter:
    def __init__(self, server_url: str, agent_id: str = "scanner-01", timeout: float = 10.0,
                 api_key: Optional[str] = None):
        self.url = server_url.rstrip("/") + "/api/ingest"
        self.agent_id = agent_id
        self.timeout = timeout
        self.headers = {"X-API-Key": api_key} if api_key else {}

    def send(self, events: List[Dict]) -> int:
        """events: [{event_type, data}, ...]"""
        if not events:
            return 0
        payload = {
            "events": [
                {"agent_id": self.agent_id, "event_type": e["event_type"], "data": e["data"]}
                for e in events
            ]
        }
        resp = requests.post(self.url, json=payload, headers=self.headers, timeout=self.timeout)
        resp.raise_for_status()
        return resp.json().get("ingested", 0)
