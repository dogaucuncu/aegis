# aegis-ml — ML engine (NIDS + phishing)

NIDS network-anomaly and phishing URL classification; scored as a separate FastAPI microservice.

## Running
```powershell
py -3.13 -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m aegis_ml.train             # train the models -> models/*.joblib
uvicorn service:app --port 8001      # /health /model-info /score/url|flow|login|domain
```

## Hybrid data
If real data exists under `ml/data/` it is used, otherwise the synthetic data is used:
- `nsl_kdd_train.txt` (NSL-KDD) — NIDS
- `phishing.csv` (columns: url,label) — phishing

Download the real data: `python scripts/fetch_datasets.py` (using the Windows cert store / truststore;
builds `phishing.csv` from 10,000 random addresses of the
[Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) feed and 10,000 legitimate pages from
[ebubekirbbr/pdd](https://github.com/ebubekirbbr/pdd)).
With real data: NIDS ~0.99 F1, phishing ~0.93 F1. Measured on 2027-01-01 with sites that were not in the
training data, the phishing model found 9 in 10 phishing addresses and also flagged 3% (https) to 11% (http) of
the harmless ones; for links taken from package documentation it was 22% and 36%. It only reads the text of an
address, so its verdict is a hint. Without the download it is only a demo: trained on the synthetic data it flagged
98% (http) and 38% (https) of the harmless addresses.

## Structure
- `aegis_ml/features.py` — URL + flow feature extraction
- `aegis_ml/datasets.py` — hybrid loader (+ synthetic generator, with label noise)
- `aegis_ml/train.py` — training + evaluation (`models/*_metrics.json`)
- `aegis_ml/serve.py`, `service.py` — model loading + scoring API
