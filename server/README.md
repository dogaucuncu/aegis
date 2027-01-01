# aegis-server — SOC server (FastAPI)

Telemetry ingestion, rule engine, hash-chain integrity, secure (ECDH/signed) ingestion and a REST API.

## Running
```powershell
py -3.13 -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --port 8000      # /docs
```

## Structure
- `app/api/` — endpoints: `ingest`, `secure_ingest`, `events`, `alerts`, `crypto`
- `app/rules.py` + `app/detection_rules/*.yml` — YAML (Sigma-like) rule engine
- `app/integrity.py` — SHA-256 hash chain (tamper-evident)
- `app/maintenance.py` — administrator tasks: `python -m app.maintenance prune|forget-baseline`
- `app/keystore.py` — ECDH (X25519) key derivation + Ed25519 verification
- `app/auth.py`, `app/middleware.py` — API key + rate limit
- `alembic/` — schema migrations (`alembic upgrade head`)

## Settings
Copy the root [.env.example](../.env.example), which explains every setting, to `.env` in the same
folder. The server reads it when it starts; environment variables that are already set win over it.
