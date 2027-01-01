"""The way to the Aegis server: its address, the API key and the certificates from the `tls` section."""
from typing import Optional

import requests
from requests.adapters import HTTPAdapter


class _PinnedAdapter(HTTPAdapter):
    """Talks only to the server whose certificate has this SHA-256 fingerprint, whatever the CAs say.

    The connection that carries the data is checked, before anything is sent over it: somebody in the
    middle could let a separate test connection through.
    """

    def __init__(self, sha256: str):
        self._pin = {"assert_fingerprint": sha256.strip()}
        super().__init__()

    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs, **self._pin)

    def proxy_manager_for(self, *args, **kwargs):
        return super().proxy_manager_for(*args, **kwargs, **self._pin)


class SocClient:
    def __init__(self, server_url: str, api_key: Optional[str] = None, tls: Optional[dict] = None,
                 timeout: float = 10.0):
        tls = tls or {}
        self.server_url = server_url.rstrip("/")
        self._pin = tls.get("pin_sha256")
        client_cert = tls.get("client_cert"), tls.get("client_key")
        self._options = {
            "headers": {"X-API-Key": api_key} if api_key else {},
            "timeout": timeout,
            "verify": tls.get("ca_cert") or True,
            "cert": client_cert if all(client_cert) else None,
        }

    def post(self, path: str, payload: dict) -> requests.Response:
        url = self.server_url + path
        if not self._pin:
            return requests.post(url, json=payload, **self._options)
        with requests.Session() as session:
            session.mount("https://", _PinnedAdapter(self._pin))
            return session.post(url, json=payload, **self._options)
