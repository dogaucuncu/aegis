# aegis-agent — endpoint agent

Collects telemetry — processes + network (psutil), **file integrity (FIM, hash-based)** and
**failed logins** (auth log tail) — and sends it in plain (HTTP) or secure (signed + ECDH/AES-GCM) mode.

For FIM/auth, add the following to `config.yaml`/`config.secure.yaml`:
```yaml
watch_paths: ["F:/aegis/lab/watched"]   # paths to monitor with FIM
auth_log: "F:/aegis/lab/auth.log"        # failed-login tail source
```

## Running
```powershell
py -3.13 -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m aegis_agent.main --config config.yaml
```

If the server runs with `AEGIS_API_KEYS`, the agent needs one of these keys: in the environment variable
`AEGIS_API_KEY`, or as `api_key:` in its config file (the variable wins).

## When the server cannot be reached
What happens in the meantime is not lost: an intruder may cut the endpoint off first. The events wait
in `queue/<agent_id>.jsonl` (`queue_file:` in the config names another place), also across a restart of
the agent, and are delivered in order, with the time at which they were seen. The file only exists while
something is waiting, and only its owner can read it (Linux, macOS), because it contains command lines.

- It holds 20,000 events or 20 MB. When it is full, the first events stay and later ones are lost; the
  server learns of the gap and raises the alert `agent-events-lost`.
- An event the server refuses for good is replaced by the same note instead of blocking the queue.
- If a connection breaks after the server has stored a batch but before it has answered, the batch is
  sent again: an event can then appear twice.

## Secure mode
First generate keys: `python scripts/provision_agent.py --agent-id agent-local`, then `config.yaml`:
```yaml
mode: secure
private_key: secrets/agent-local.key            # Ed25519 (signing)
x25519_key: secrets/agent-local.x25519.key      # X25519 (ECDH)
server_x25519_pub: secrets/server_x25519.pub
```
The AES key is not stored on disk; it is derived via ECDH+HKDF.

## mTLS
Works in both modes, for the events as well as for the TPM attestation. Generate the certificates with
`python scripts/gen_certs.py`, start the server as described in the [main README](../README.md#mtls-mutual-tls)
and add to the config (relative paths start at the folder the agent is started from):
```yaml
server_url: "https://localhost:8443"
tls:
  ca_cert: ../certs/ca.pem
  client_cert: ../certs/client.pem
  client_key: ../certs/client.key
  # Optional certificate pinning: the SHA-256 fingerprint of server.pem. The agent then talks to no
  # other server, even if a CA it trusts vouches for it.
  # pin_sha256: "..."
```
