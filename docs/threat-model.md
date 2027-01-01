# Aegis — Threat Model (summary)

A mini-SOC for educational/portfolio purposes. Below is a summary of the protected assets,
attacker capabilities, countermeasures and known limitations.

## Assets
- Telemetry events and alerts (integrity + provenance are critical).
- Agent↔server channel (confidentiality + identity).
- Detection rules and ML models.

## Attacker model
- **Passive/active attacker on the network:** sniffs, captures and replays traffic.
- **Unauthorized client:** tries to inject forged events into the API.
- **Insider tampering:** tries to retroactively modify stored logs.

## Countermeasures (implemented)
| Threat | Countermeasure |
|--------|----------------|
| Forged event injection | API key auth (`X-API-Key`) + Ed25519 signature on the secure endpoint |
| Eavesdropping (confidentiality) | AES-256-GCM (ECDH+HKDF derived key) + optional mTLS |
| Key leakage (at-rest AES) | AES is not stored on disk; derived via X25519 ECDH |
| Replay | Timestamp freshness (±5 min) + nonce replay rejection (decoded nonce bytes, so re-encoding the base64 does not help) |
| Agent impersonation | A signed event is accepted only for the agent that owns the key |
| Look-alike accounts (Unicode homoglyphs, zero-width characters) | Usernames are plain ASCII and unique regardless of case; attempted names are shown escaped |
| Password guessing / account enumeration | Attempts are counted atomically before the check (parallel guesses get no extra tries); unknown names answer and time like real ones |
| TOTP code reuse | Each code is accepted once |
| Log tampering | SHA-256 hash chain (tamper-evident) + signature verification; the last hash is recorded separately, so deleting the newest events shows as well |
| Endpoint cut off from the server before the attack | The agent keeps its events, also on disk, and delivers them later with their own time; if its queue was full the server raises an alert |
| Bootkit that waits for the agent to restart | The TPM baseline is accepted once; only an administrator on the server can remove it |
| Auto-response turned against a legitimate user | An address is blocked only if it reached the rule's threshold on its own |
| Request flood (DoS) | Per-IP rate limit (configurable) |
| Unauthorized origin | CORS allowlist |

## Known limitations / out of scope
- mTLS over a real connection is tested in `tests/test_agent_tls.py`, but not on the development
  machine, whose antivirus (Norton) intercepts TLS; there `scripts/mtls_selftest.py` checks the
  certificates in memory.
- Somebody with administrator rights on an endpoint can stop the agent or delete its queue.
- The hash chain has no secret key, and its last hash is stored in the same database: it catches an
  edited or deleted row, not somebody who can write to the whole database and recomputes the chain.
- The hash chain is global; a multi-process/distributed deployment requires row-level DB locking
  (serialized with a threading lock in a single process).
- The ML NIDS scores flow vectors rather than real live-stream features (no flow collector).
- The offensive scanner is intended only for authorized/lab targets.
- Key rotation, a secrets-management vault and audit-log signing-key protection are out of scope.
