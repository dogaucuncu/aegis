"""Sends collected events to the Aegis server as plain JSON (secure_sender.py signs and encrypts them)."""
from typing import Dict, List

from .client import SocClient


class Sender:
    def __init__(self, client: SocClient, agent_id: str):
        self.client = client
        self.agent_id = agent_id

    def send(self, events: List[Dict]) -> int:
        if not events:
            return 0
        payload = {"events": [{**e, "agent_id": self.agent_id} for e in events]}
        resp = self.client.post("/api/ingest", payload)
        resp.raise_for_status()
        return resp.json().get("ingested", 0)
