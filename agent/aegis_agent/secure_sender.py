"""Secure sender: signs events (Ed25519) + encrypts (AES-GCM) + sends them."""
import datetime as dt
from typing import Dict, List

from aegis_crypto import aesgcm, canonical, derive_aes_key, keys, pfs, signing

from .client import SocClient


class SecureSender:
    def __init__(
        self,
        client: SocClient,
        agent_id: str,
        private_key_path: str,
        x25519_key_path: str,
        server_x25519_pub_path: str,
        use_pfs: bool = False,
    ):
        self.client = client
        self.agent_id = agent_id
        self.priv = keys.load_private_key(private_key_path)
        # The server's static X25519 public key (recipient for ECDH).
        self.server_pub = keys.load_x25519_public(server_x25519_pub_path)
        self.use_pfs = use_pfs
        # v1 (static-static): derive the long-lived AES key once via ECDH(agent_priv, server_pub).
        # v2 (PFS): a fresh key is derived per message in send(); no static AES key is kept.
        x_priv = keys.load_x25519_private(x25519_key_path)
        self.aes = derive_aes_key(x_priv, self.server_pub)

    def _sign_event(self, e: Dict) -> Dict:
        ts = e.get("timestamp")
        cbytes = canonical.event_canonical(self.agent_id, e["event_type"], ts, e.get("data", {}))
        return {
            "agent_id": self.agent_id,
            "event_type": e["event_type"],
            "timestamp": ts,
            "data": e.get("data", {}),
            "signature": signing.sign(self.priv, cbytes),
        }

    def send(self, events: List[Dict]) -> int:
        if not events:
            return 0
        signed = [self._sign_event(e) for e in events]
        # ts: freshness stamp for replay protection (naive UTC isoformat).
        ts = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None).isoformat()
        plaintext = canonical.canonical_bytes({"ts": ts, "events": signed})
        if self.use_pfs:
            aes, epk = pfs.sender_session_key(self.server_pub)  # fresh ephemeral key per message
            nonce, ciphertext = aesgcm.encrypt(aes, plaintext)
            envelope = {"agent_id": self.agent_id, "nonce": nonce, "ciphertext": ciphertext,
                        "version": 2, "epk": epk}
        else:
            nonce, ciphertext = aesgcm.encrypt(self.aes, plaintext)
            envelope = {"agent_id": self.agent_id, "nonce": nonce, "ciphertext": ciphertext}
        resp = self.client.post("/api/ingest/secure", envelope)
        resp.raise_for_status()
        return resp.json().get("ingested", 0)
