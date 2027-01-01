"""Aegis agent — periodic collection loop (plain or secure mode)."""
import argparse
import logging
import os
import re
import time
from pathlib import Path

import requests
import yaml

from .client import SocClient
from .collector import TelemetryCollector
from .outbox import Outbox
from .sender import Sender

logging.basicConfig(level=logging.INFO, format="%(asctime)s [aegis-agent] %(levelname)s %(message)s")
log = logging.getLogger("aegis.agent")

BASE_DIR = Path(__file__).resolve().parent.parent  # agent/; relative paths in the config start here


def load_config(path: str) -> dict:
    cfg_path = Path(path)
    if cfg_path.exists():
        with open(cfg_path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    return {}


def build_client(cfg: dict, server_url: str) -> SocClient:
    """The API key is for a server that runs with AEGIS_API_KEYS; the environment wins over the file."""
    api_key = os.getenv("AEGIS_API_KEY") or str(cfg.get("api_key") or "")
    return SocClient(server_url, api_key=api_key.strip(), tls=cfg.get("tls"))


def build_sender(cfg: dict, client: SocClient, agent_id: str):
    """Signed+encrypted sender if mode=secure, otherwise the plain sender."""
    if cfg.get("mode") == "secure":
        from .secure_sender import SecureSender

        return SecureSender(
            client,
            agent_id,
            private_key_path=str(BASE_DIR / cfg["private_key"]),
            x25519_key_path=str(BASE_DIR / cfg["x25519_key"]),
            server_x25519_pub_path=str(BASE_DIR / cfg["server_x25519_pub"]),
            use_pfs=cfg.get("pfs", False),
        )
    return Sender(client, agent_id)


def build_outbox(cfg: dict, agent_id: str) -> Outbox:
    """One file per agent: several of them may run from the same folder."""
    name = re.sub(r"[^A-Za-z0-9_.-]", "_", agent_id)
    return Outbox(BASE_DIR / cfg.get("queue_file", f"queue/{name}.jsonl"))


def reason(exc: requests.RequestException) -> str:
    """With the server's own words, if there are any: a wrong API key, an agent it does not know ..."""
    return f"{exc} {exc.response.text[:200] if exc.response is not None else ''}".strip()


def main():
    parser = argparse.ArgumentParser(description="Aegis endpoint agent")
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--server")
    parser.add_argument("--agent-id")
    parser.add_argument("--interval", type=float)
    args = parser.parse_args()

    cfg = load_config(args.config)
    server_url = args.server or cfg.get("server_url", "http://127.0.0.1:8000")
    agent_id = args.agent_id or cfg.get("agent_id", "agent-local")
    interval = args.interval or cfg.get("interval", 5.0)

    collector = TelemetryCollector(
        watch_paths=cfg.get("watch_paths"),
        auth_log=cfg.get("auth_log"),
        monitor_arp=cfg.get("monitor_arp", False),
        arp_table_file=cfg.get("arp_table_file"),
        monitor_flood=cfg.get("monitor_flood", False),
        flood_window=cfg.get("flood_window", 60),
        flood_threshold=cfg.get("flood_threshold", 50),
        canary_paths=cfg.get("canary_paths"),
    )
    client = build_client(cfg, server_url)
    sender = build_sender(cfg, client, agent_id)
    outbox = build_outbox(cfg, agent_id)
    mode = cfg.get("mode", "plain")

    # Optional TPM 2.0 measured-boot attestation (Milestone 7), on its own cadence, so boot tampering
    # (bootkit / evil-maid) trips an alert. The golden baseline is enrolled on the first contact.
    attestor = None
    attest_interval = float(cfg.get("tpm_attest_interval", 60))
    last_attest = 0.0
    if cfg.get("tpm_attest"):
        from .tpm_attest import TpmAttestor

        attestor = TpmAttestor(agent_id, BASE_DIR / cfg.get("tpm_ak_key", "secrets/ak_ed25519.key"))

    log.info("%s -> %s (mode=%s, every %ss)", agent_id, server_url, mode, interval)
    while True:
        # The collection loop must be resilient: a single failed round must not crash the agent.
        try:
            sent = outbox.deliver(collector.collect(), sender.send, seconds=interval)
            if sent:
                log.info("%s events sent", sent)
        except requests.RequestException as exc:
            log.warning("not delivered, %s events are waiting: %s", len(outbox), reason(exc))
        except Exception:
            log.exception("collection/send round failed, %s events are waiting", len(outbox))
        if attestor is not None and (time.time() - last_attest) >= attest_interval:
            try:
                log.info("TPM attestation: %s", attestor.attest(client).get("result"))
            except requests.RequestException as exc:
                log.warning("TPM attestation: no answer from the server: %s", reason(exc))
            except Exception:
                log.exception("TPM attestation round failed")
            last_attest = time.time()
        time.sleep(interval)


if __name__ == "__main__":
    main()
